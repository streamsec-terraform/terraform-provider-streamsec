package provider

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func strList(values ...string) types.List {
	elems := make([]attr.Value, len(values))
	for i, v := range values {
		elems[i] = types.StringValue(v)
	}
	return types.ListValueMust(types.StringType, elems)
}

func listStrings(t *testing.T, l types.List) []string {
	t.Helper()
	if l.IsNull() || l.IsUnknown() {
		t.Fatalf("list is %s", l)
	}
	var out []string
	for _, e := range l.Elements() {
		out = append(out, e.(types.String).ValueString())
	}
	return out
}

func connectPlan() AWSOrganizationConnectResourceModel {
	return AWSOrganizationConnectResourceModel{
		OrganizationID:                 types.StringValue("o1"),
		OrganizationalUnitIDs:          strList("ou-a"),
		RealtimeRegions:                strList("eu-west-1", "us-east-1"),
		AutoOnboard:                    types.BoolValue(true),
		IncludedAccountIDs:             strList(),
		ExcludedAccountIDs:             strList(),
		TimeoutMinutes:                 types.Int64Value(30),
		RootID:                         types.StringUnknown(),
		EffectiveOrganizationalUnitIDs: types.ListUnknown(types.StringType),
		EffectiveRealtimeRegions:       types.ListUnknown(types.StringType),
		CollectorSkipAccountIDs:        types.ListUnknown(types.StringType),
	}
}

func connectState() AWSOrganizationConnectResourceModel {
	m := connectPlan()
	m.RootID = types.StringValue("r-1")
	m.EffectiveOrganizationalUnitIDs = strList("ou-a")
	m.EffectiveRealtimeRegions = strList("eu-west-1", "us-east-1")
	m.CollectorSkipAccountIDs = strList()
	return m
}

const savedRecord = `{"_id":"o1","status":"CONNECTED","root_id":"r-1","access":{"ou_ids":["ou-a"]},"realtime_regions":["eu-west-1","us-east-1"],"collector_skip_account_ids":["999"]}`

func connectedSeq() map[string][]fakeResponse {
	return map[string][]fakeResponse{
		"POST verify":              {trpcOK(`{"_id":"o1","status":"PENDING_DEPLOY"}`), trpcOK(`{"_id":"o1","status":"CONNECTED"}`)},
		"GET get":                  {trpcOK(`{"_id":"o1","status":"CONNECTED","root_id":"r-1"}`)},
		"POST saveFolders":         {trpcOK(savedRecord)},
		"POST saveRealtimeRegions": {trpcOK(savedRecord)},
		"POST saveSelection":       {trpcOK(savedRecord)},
	}
}

func TestConnectWaitsForConnectedThenSaves(t *testing.T) {
	f, c := newOrgFake(t, connectedSeq())
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)

	state, diags := doCreate(t, r, s, connectPlan())
	requireNoDiags(t, diags)

	want := "POST verify,POST verify,GET get,POST saveFolders,POST saveRealtimeRegions,POST saveSelection"
	if got := strings.Join(f.procedures(), ","); got != want {
		t.Errorf("calls = %s, want %s", got, want)
	}
	for i, proc := range []string{"verify", "verify", "get"} {
		if got := jsonOf(t, f.bodyOf(proc, i%2)); got != `{"id":"o1"}` {
			t.Errorf("%s input = %s", proc, got)
		}
	}
	if got := jsonOf(t, f.bodyOf("saveFolders", 0)); got != `{"id":"o1","ou_ids":["ou-a"]}` {
		t.Errorf("saveFolders = %s", got)
	}
	if got := jsonOf(t, f.bodyOf("saveRealtimeRegions", 0)); got != `{"id":"o1","regions":["eu-west-1","us-east-1"]}` {
		t.Errorf("saveRealtimeRegions = %s", got)
	}
	if got := jsonOf(t, f.bodyOf("saveSelection", 0)); got != `{"auto_onboard":true,"id":"o1","select_all":true,"ticked_account_ids":[],"unticked_account_ids":[]}` {
		t.Errorf("saveSelection = %s", got)
	}
	var got AWSOrganizationConnectResourceModel
	getState(t, state, &got)
	if got.RootID.ValueString() != "r-1" || strings.Join(listStrings(t, got.EffectiveOrganizationalUnitIDs), ",") != "ou-a" ||
		strings.Join(listStrings(t, got.CollectorSkipAccountIDs), ",") != "999" ||
		strings.Join(listStrings(t, got.EffectiveRealtimeRegions), ",") != "eu-west-1,us-east-1" {
		t.Errorf("state = %+v", got)
	}
}

func TestConnectNullRegionsSkipsSaveRealtimeRegions(t *testing.T) {
	seq := connectedSeq()
	delete(seq, "POST saveRealtimeRegions")
	f, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	plan := connectPlan()
	plan.RealtimeRegions = types.ListNull(types.StringType)

	_, diags := doCreate(t, r, s, plan)
	requireNoDiags(t, diags)

	for _, p := range f.procedures() {
		if strings.Contains(p, "saveRealtimeRegions") {
			t.Errorf("unexpected call %s", p)
		}
	}
}

func TestConnectEmptyRegionsTurnsRealtimeOff(t *testing.T) {
	f, c := newOrgFake(t, connectedSeq())
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	plan := connectPlan()
	plan.RealtimeRegions = strList()

	_, diags := doCreate(t, r, s, plan)
	requireNoDiags(t, diags)

	if got := jsonOf(t, f.bodyOf("saveRealtimeRegions", 0)); got != `{"id":"o1","regions":[]}` {
		t.Errorf("saveRealtimeRegions = %s", got)
	}
}

func TestConnectRoleFailureIsRetried(t *testing.T) {
	seq := connectedSeq()
	seq["POST verify"] = []fakeResponse{
		trpcOK(`{"status":"PENDING_DEPLOY","access_checks":[{"code":"ROLE","state":"failed"}]}`),
		trpcOK(`{"status":"CONNECTED"}`),
	}
	_, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	_, diags := doCreate(t, r, s, connectPlan())
	requireNoDiags(t, diags)

	for _, code := range []string{"ROLE", "READ_ORGANIZATION"} {
		seq = connectedSeq()
		seq["POST verify"] = []fakeResponse{trpcOK(`{"status":"PENDING_DEPLOY","access_checks":[{"code":"` + code + `","state":"failed"}]}`)}
		_, c = newOrgFake(t, seq)
		r = NewAWSOrganizationConnectResource()
		s := configured(t, r, c)
		plan := connectPlan()
		plan.TimeoutMinutes = types.Int64Value(1000)
		_, diags = doCreate(t, r, s, plan)
		requireError(t, diags, code, "after the first failure")
	}
}

func TestConnectFailedCheckStopsAtOnce(t *testing.T) {
	seq := connectedSeq()
	seq["POST verify"] = []fakeResponse{trpcOK(`{"status":"PENDING_DEPLOY","access_checks":[{"code":"STACKSETS","state":"failed"}]}`)}
	f, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)

	_, diags := doCreate(t, r, s, connectPlan())

	requireError(t, diags, "STACKSETS", "trusted access")
	if got := strings.Join(f.procedures(), ","); got != "POST verify" {
		t.Errorf("calls = %s", got)
	}
}

func TestConnectTimeoutShowsLastChecks(t *testing.T) {
	seq := connectedSeq()
	seq["POST verify"] = []fakeResponse{trpcOK(`{"status":"PENDING_DEPLOY","access_checks":[{"code":"STACK","state":"running"}]}`)}
	_, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	plan := connectPlan()
	plan.TimeoutMinutes = types.Int64Value(3)

	_, diags := doCreate(t, r, s, plan)

	requireError(t, diags, "o1", "STACK=running")
}

func accountsSeq(seq map[string][]fakeResponse, current int) {
	seq["GET accounts"] = []fakeResponse{trpcOK(`{"results":[{"aws_account_id":"111"},{"aws_account_id":"222"}],"total":2,"current":` + itoa(current) + `}`)}
}

func TestConnectExclusionsTickTheRest(t *testing.T) {
	seq := connectedSeq()
	accountsSeq(seq, 2)
	f, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	plan := connectPlan()
	plan.ExcludedAccountIDs = strList("222")

	_, diags := doCreate(t, r, s, plan)
	requireNoDiags(t, diags)

	if got := jsonOf(t, f.bodyOf("accounts", 0)); got != `{"id":"o1","limit":100,"skip":0}` {
		t.Errorf("accounts input = %s", got)
	}
	if got := jsonOf(t, f.bodyOf("saveSelection", 0)); got != `{"auto_onboard":true,"id":"o1","select_all":false,"ticked_account_ids":["111"],"unticked_account_ids":["222"]}` {
		t.Errorf("saveSelection = %s", got)
	}
}

func TestConnectInclusionsUntickTheRest(t *testing.T) {
	seq := connectedSeq()
	accountsSeq(seq, 2)
	f, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	plan := connectPlan()
	plan.IncludedAccountIDs = strList("111")

	_, diags := doCreate(t, r, s, plan)
	requireNoDiags(t, diags)

	if got := jsonOf(t, f.bodyOf("saveSelection", 0)); got != `{"auto_onboard":true,"id":"o1","select_all":false,"ticked_account_ids":["111"],"unticked_account_ids":["222"]}` {
		t.Errorf("saveSelection = %s", got)
	}
}

func TestConnectBothListsRefused(t *testing.T) {
	f, c := newOrgFake(t, nil)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	plan := connectPlan()
	plan.IncludedAccountIDs = strList("111")
	plan.ExcludedAccountIDs = strList("222")
	cfg := tfsdk.Config{Schema: s, Raw: planOf(t, s, plan).Raw}
	resp := &resource.ValidateConfigResponse{}
	r.(resource.ResourceWithValidateConfig).ValidateConfig(context.Background(), resource.ValidateConfigRequest{Config: cfg}, resp)
	requireError(t, resp.Diagnostics, "included_account_ids", "excluded_account_ids")
	if len(f.procedures()) != 0 {
		t.Errorf("API calls made: %v", f.procedures())
	}

	ok := connectPlan()
	resp = &resource.ValidateConfigResponse{}
	r.(resource.ResourceWithValidateConfig).ValidateConfig(context.Background(), resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: s, Raw: planOf(t, s, ok).Raw}}, resp)
	requireNoDiags(t, resp.Diagnostics)
}

func TestConnectExclusionsRefusedOverOneThousand(t *testing.T) {
	seq := connectedSeq()
	accountsSeq(seq, 1001)
	f, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	plan := connectPlan()
	plan.ExcludedAccountIDs = strList("222")

	_, diags := doCreate(t, r, s, plan)

	requireError(t, diags, "1000")
	for _, p := range f.procedures() {
		if strings.Contains(p, "saveSelection") {
			t.Errorf("unexpected call %s", p)
		}
	}
}

func TestConnectFolderMissingShowsReason(t *testing.T) {
	seq := connectedSeq()
	seq["POST saveFolders"] = []fakeResponse{trpcFail(400, "Folder not found (folder_missing)")}
	_, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)

	_, diags := doCreate(t, r, s, connectPlan())

	requireError(t, diags, "folder_missing")
}

func TestConnectReadPrefersPendingChange(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{"GET get": {trpcOK(
		`{"_id":"o1","root_id":"r-1","access":{"ou_ids":["ou-a"]},"realtime_regions":["eu-west-1","us-east-1"],"collector_skip_account_ids":[],"pending_change":{"collector_skip_account_ids":["333"]}}`)}})
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)

	state, diags := doRead(t, r, s, connectState())
	requireNoDiags(t, diags)

	var got AWSOrganizationConnectResourceModel
	getState(t, state, &got)
	if strings.Join(listStrings(t, got.CollectorSkipAccountIDs), ",") != "333" {
		t.Errorf("collector_skip_account_ids = %v", got.CollectorSkipAccountIDs)
	}
	if strings.Join(listStrings(t, got.EffectiveOrganizationalUnitIDs), ",") != "ou-a" {
		t.Errorf("effective ou = %v", got.EffectiveOrganizationalUnitIDs)
	}
}

func TestConnectReadWritesOutsideChangeIntoOrganizationalUnits(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{"GET get": {trpcOK(
		`{"_id":"o1","root_id":"r-1","access":{"ou_ids":["ou-b"]},"realtime_regions":["ap-south-1"],"collector_skip_account_ids":[]}`)}})
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)

	state, diags := doRead(t, r, s, connectState())
	requireNoDiags(t, diags)

	var got AWSOrganizationConnectResourceModel
	getState(t, state, &got)
	if strings.Join(listStrings(t, got.OrganizationalUnitIDs), ",") != "ou-b" ||
		strings.Join(listStrings(t, got.EffectiveOrganizationalUnitIDs), ",") != "ou-b" {
		t.Errorf("ou ids = %v / %v", got.OrganizationalUnitIDs, got.EffectiveOrganizationalUnitIDs)
	}
	if strings.Join(listStrings(t, got.RealtimeRegions), ",") != "ap-south-1" {
		t.Errorf("realtime_regions = %v", got.RealtimeRegions)
	}
}

func TestConnectReadKeepsConfiguredValuesWhenUnchanged(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{"GET get": {trpcOK(
		`{"_id":"o1","root_id":"r-1","access":{"ou_ids":["ou-a"]},"realtime_regions":["us-east-1","eu-west-1"],"collector_skip_account_ids":[]}`)}})
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)

	state, diags := doRead(t, r, s, connectState())
	requireNoDiags(t, diags)

	var got AWSOrganizationConnectResourceModel
	getState(t, state, &got)
	if strings.Join(listStrings(t, got.RealtimeRegions), ",") != "eu-west-1,us-east-1" {
		t.Errorf("realtime_regions = %v", got.RealtimeRegions)
	}
}

func TestConnectReadGoneRemovesState(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{"GET get": {trpcFail(404, "not found")}})
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	state, diags := doRead(t, r, s, connectState())
	requireNoDiags(t, diags)
	if !state.Raw.IsNull() {
		t.Error("state still set after a 404")
	}
}

func TestConnectUpdateSavesWithoutWaiting(t *testing.T) {
	seq := connectedSeq()
	delete(seq, "POST verify")
	f, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	plan := connectState()
	plan.OrganizationalUnitIDs = strList("ou-b")
	plan.EffectiveOrganizationalUnitIDs = types.ListUnknown(types.StringType)
	plan.EffectiveRealtimeRegions = types.ListUnknown(types.StringType)
	plan.CollectorSkipAccountIDs = types.ListUnknown(types.StringType)

	state, diags := doUpdate(t, r, s, connectState(), plan)
	requireNoDiags(t, diags)

	want := "POST saveFolders,POST saveRealtimeRegions,POST saveSelection"
	if got := strings.Join(f.procedures(), ","); got != want {
		t.Errorf("calls = %s, want %s", got, want)
	}
	if got := jsonOf(t, f.bodyOf("saveFolders", 0)); got != `{"id":"o1","ou_ids":["ou-b"]}` {
		t.Errorf("saveFolders = %s", got)
	}
	var got AWSOrganizationConnectResourceModel
	getState(t, state, &got)
	if got.RootID.ValueString() != "r-1" || strings.Join(listStrings(t, got.CollectorSkipAccountIDs), ",") != "999" {
		t.Errorf("state = %+v", got)
	}
}

func TestConnectDeleteCallsNothing(t *testing.T) {
	f, c := newOrgFake(t, nil)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	requireNoDiags(t, doDelete(t, r, s, connectState()))
	if len(f.procedures()) != 0 {
		t.Errorf("API calls made: %v", f.procedures())
	}
}

func runConnectModifyPlan(t *testing.T, plan AWSOrganizationConnectResourceModel) AWSOrganizationConnectResourceModel {
	t.Helper()
	_, c := newOrgFake(t, nil)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	resp := &resource.ModifyPlanResponse{Plan: planOf(t, s, plan)}
	r.(resource.ResourceWithModifyPlan).ModifyPlan(context.Background(), resource.ModifyPlanRequest{
		Plan: planOf(t, s, plan), State: stateOf(t, s, connectState()),
	}, resp)
	requireNoDiags(t, resp.Diagnostics)
	var got AWSOrganizationConnectResourceModel
	requireNoDiags(t, resp.Plan.Get(context.Background(), &got))
	return got
}

func TestConnectModifyPlanKeepsComputedValuesOnAccountEdit(t *testing.T) {
	plan := connectPlan()
	plan.ExcludedAccountIDs = strList("222")
	got := runConnectModifyPlan(t, plan)
	if !got.EffectiveOrganizationalUnitIDs.Equal(strList("ou-a")) ||
		!got.EffectiveRealtimeRegions.Equal(strList("eu-west-1", "us-east-1")) ||
		!got.CollectorSkipAccountIDs.Equal(strList()) {
		t.Errorf("computed values = %v %v %v", got.EffectiveOrganizationalUnitIDs, got.EffectiveRealtimeRegions, got.CollectorSkipAccountIDs)
	}
}

func TestConnectModifyPlanLeavesComputedUnknownOnFolderEdit(t *testing.T) {
	plan := connectPlan()
	plan.OrganizationalUnitIDs = strList("ou-b")
	got := runConnectModifyPlan(t, plan)
	if !got.EffectiveOrganizationalUnitIDs.IsUnknown() || !got.EffectiveRealtimeRegions.IsUnknown() || !got.CollectorSkipAccountIDs.IsUnknown() {
		t.Errorf("computed values should be unknown: %v %v %v", got.EffectiveOrganizationalUnitIDs, got.EffectiveRealtimeRegions, got.CollectorSkipAccountIDs)
	}
}

func TestTimeoutMinutesMustBePositive(t *testing.T) {
	for name, r := range map[string]resource.Resource{"connect": NewAWSOrganizationConnectResource(), "install_ack": NewAWSOrganizationInstallAckResource()} {
		t.Run(name, func(t *testing.T) {
			_, c := newOrgFake(t, nil)
			s := configured(t, r, c)
			attr := s.Attributes["timeout_minutes"].(rschema.Int64Attribute)
			for v, wantErr := range map[int64]bool{0: true, 1: false, 60: false} {
				resp := &validator.Int64Response{}
				for _, val := range attr.Validators {
					val.ValidateInt64(context.Background(), validator.Int64Request{Path: path.Root("timeout_minutes"), ConfigValue: types.Int64Value(v)}, resp)
				}
				if resp.Diagnostics.HasError() != wantErr {
					t.Errorf("timeout_minutes=%d: error = %v, want %v", v, resp.Diagnostics.HasError(), wantErr)
				}
			}
		})
	}
}

func TestConnectWaitRetriesTransientErrors(t *testing.T) {
	cases := []struct {
		name      string
		verify    []fakeResponse
		get       []fakeResponse
		wantErr   string
		wantCalls int
	}{
		{"transient then success", []fakeResponse{trpcFail(503, "unavailable"), trpcOK(`{"_id":"o1","status":"CONNECTED"}`)},
			[]fakeResponse{trpcFail(500, "boom"), trpcOK(`{"_id":"o1","root_id":"r-1"}`)}, "", 5},
		{"three in a row", []fakeResponse{trpcFail(503, "unavailable")}, nil, "503", 3},
		{"client error at once", []fakeResponse{trpcFail(403, "forbidden")}, nil, "403", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seq := connectedSeq()
			seq["POST verify"] = tc.verify
			if tc.get != nil {
				seq["GET get"] = tc.get
			}
			f, c := newOrgFake(t, seq)
			r := NewAWSOrganizationConnectResource()
			s := configured(t, r, c)
			_, diags := doCreate(t, r, s, connectPlan())
			if tc.wantErr == "" {
				requireNoDiags(t, diags)
			} else {
				requireError(t, diags, "o1", tc.wantErr)
			}
			waits := 0
			for _, p := range f.procedures() {
				if p == "POST verify" || p == "GET get" {
					waits++
				}
			}
			if waits != tc.wantCalls {
				t.Errorf("wait calls = %d, want %d: %v", waits, tc.wantCalls, f.procedures())
			}
		})
	}
}

func TestConnectUnknownAccountIDsWarn(t *testing.T) {
	for _, field := range []string{"included", "excluded"} {
		t.Run(field, func(t *testing.T) {
			seq := connectedSeq()
			accountsSeq(seq, 2)
			_, c := newOrgFake(t, seq)
			r := NewAWSOrganizationConnectResource()
			s := configured(t, r, c)
			plan := connectPlan()
			if field == "included" {
				plan.IncludedAccountIDs = strList("111", "333")
			} else {
				plan.ExcludedAccountIDs = strList("333", "222")
			}
			_, diags := doCreate(t, r, s, plan)
			if diags.HasError() || len(diags.Warnings()) != 1 {
				t.Fatalf("diagnostics: %s", diagsText(diags))
			}
			if text := diagsText(diags); !strings.Contains(text, "333") || strings.Contains(text, "222") || strings.Contains(text, "111") {
				t.Errorf("warning text: %s", text)
			}
		})
	}
}

// An empty page before the total means Stream did not list every account: saving would drop the unread ones.
func TestConnectIncompleteAccountListIsAnError(t *testing.T) {
	seq := connectedSeq()
	seq["GET accounts"] = []fakeResponse{trpcOK(`{"results":[{"aws_account_id":"111"}],"total":300,"current":300}`), trpcOK(`{"results":[],"total":300,"current":300}`)}
	_, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	plan := connectPlan()
	plan.IncludedAccountIDs = strList("333")
	_, diags := doCreate(t, r, s, plan)
	requireError(t, diags, "of 300 accounts", "try again")
}

func TestConnectGetFailuresCountedAfterVerifySuccess(t *testing.T) {
	seq := connectedSeq()
	seq["POST verify"] = []fakeResponse{trpcOK(`{"_id":"o1","status":"CONNECTED"}`)}
	seq["GET get"] = []fakeResponse{trpcFail(503, "unavailable")}
	f, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	_, diags := doCreate(t, r, s, connectPlan())
	requireError(t, diags, "o1", "503")
	gets := 0
	for _, p := range f.procedures() {
		if p == "GET get" {
			gets++
		}
	}
	if gets != 3 {
		t.Errorf("get calls = %d, want 3: %v", gets, f.procedures())
	}
}

func TestConnectUnknownAccountIDsNamedOnce(t *testing.T) {
	seq := connectedSeq()
	accountsSeq(seq, 2)
	_, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	plan := connectPlan()
	plan.IncludedAccountIDs = strList("333", "333", "111")
	_, diags := doCreate(t, r, s, plan)
	if text := diagsText(diags); strings.Count(text, "333") != 1 || !strings.Contains(text, "Check the IDs") {
		t.Errorf("diagnostics: %s", text)
	}
}

func TestConnectUnknownAccountIDsNoWarningOnZeroTotal(t *testing.T) {
	seq := connectedSeq()
	seq["GET accounts"] = []fakeResponse{trpcOK(`{"results":[],"total":0,"current":0}`)}
	_, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	plan := connectPlan()
	plan.IncludedAccountIDs = strList("333")
	_, diags := doCreate(t, r, s, plan)
	requireNoDiags(t, diags)
}

// A short page before the total (99 then 1 of 101) also means an incomplete list.
func TestConnectShortPageAccountListIsAnError(t *testing.T) {
	ids := make([]string, 99)
	for i := range ids {
		ids[i] = fmt.Sprintf(`{"aws_account_id":"%03d"}`, i)
	}
	seq := connectedSeq()
	seq["GET accounts"] = []fakeResponse{
		trpcOK(`{"results":[` + strings.Join(ids, ",") + `],"total":101,"current":101}`),
		trpcOK(`{"results":[{"aws_account_id":"999"}],"total":101,"current":101}`),
	}
	_, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	plan := connectPlan()
	plan.ExcludedAccountIDs = strList("000")
	_, diags := doCreate(t, r, s, plan)
	requireError(t, diags, "100 of 101 accounts", "try again")
}
