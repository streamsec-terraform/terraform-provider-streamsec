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
	"github.com/hashicorp/terraform-plugin-go/tftypes"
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

// included_account_ids is exact: auto_onboard is sent off even when it is on.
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

	if got := jsonOf(t, f.bodyOf("saveSelection", 0)); got != `{"auto_onboard":false,"id":"o1","select_all":false,"ticked_account_ids":["111"],"unticked_account_ids":["222"]}` {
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

	want := "POST saveFolders" // only the changed setting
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
	state := connectState()
	return runConnectModifyPlanWith(t, plan, plan, &state)
}

// runConnectModifyPlanWith runs ModifyPlan with a config and a prior state (nil: create).
func runConnectModifyPlanWith(t *testing.T, plan, config AWSOrganizationConnectResourceModel, state *AWSOrganizationConnectResourceModel) AWSOrganizationConnectResourceModel {
	t.Helper()
	_, c := newOrgFake(t, nil)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	req := resource.ModifyPlanRequest{
		Plan:   planOf(t, s, plan),
		Config: tfsdk.Config{Schema: s, Raw: planOf(t, s, config).Raw},
		State:  tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(context.Background()), nil)},
	}
	if state != nil {
		req.State = stateOf(t, s, *state)
	}
	resp := &resource.ModifyPlanResponse{Plan: planOf(t, s, plan)}
	r.(resource.ResourceWithModifyPlan).ModifyPlan(context.Background(), req, resp)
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

func TestConnectReadRefreshesAccountChoice(t *testing.T) {
	const rec = `{"_id":"o1","root_id":"r-1","access":{"ou_ids":["ou-a"]},"realtime_regions":["eu-west-1","us-east-1"],"collector_skip_account_ids":[],"install_done_at":"2026-12-09T10:00:00Z","auto_onboard":%s}`
	// 111 and 222 chosen, 333 not; 444 no choice yet; 555 connected on its own; 666 outside the folders; 777 left.
	const members = `{"total":7,"current":6,"results":[
		{"aws_account_id":"111","in_access":true,"selected":true},
		{"aws_account_id":"222","in_access":true,"selected":true},
		{"aws_account_id":"333","in_access":true,"selected":false},
		{"aws_account_id":"444","in_access":true,"selected":null},
		{"aws_account_id":"555","in_access":true,"selected":false,"already_connected":true},
		{"aws_account_id":"666","in_access":false,"selected":false},
		{"aws_account_id":"777","in_access":true,"selected":false,"left_at":"2026-12-01T00:00:00Z"}]}`
	cases := []struct {
		name               string
		auto               string // auto_onboard in Stream
		priorAuto          bool   // auto_onboard in the state
		included, excluded []string
		wantIncluded       string // "-": unchanged
		wantExcluded       string
		wantAuto           bool
	}{
		{"no lists, 333 unticked in Stream", "true", true, nil, nil, "-", "333", true},
		{"excluded matches", "true", true, nil, []string{"333"}, "-", "-", true},
		{"excluded 222 ticked in Stream", "true", true, nil, []string{"222", "333"}, "-", "333", true},
		{"included matches (999 not a member)", "false", false, []string{"111", "222", "999"}, nil, "-", "-", false},
		{"included 111 only, 222 ticked in Stream", "false", false, []string{"111"}, nil, "111,222", "-", false},
		{"included is exact: 222 auto-onboarded is a difference", "true", true, []string{"111"}, nil, "111,222", "-", true},
		{"auto_onboard turned off in Stream", "false", true, nil, []string{"333"}, "-", "-", false},
		{"included: auto_onboard turned on in Stream is a difference", "true", false, []string{"111", "222"}, nil, "-", "-", true},
		{"included: auto_onboard off in Stream matches", "false", false, []string{"111", "222"}, nil, "-", "-", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, c := newOrgFake(t, map[string][]fakeResponse{
				"GET get":      {trpcOK(fmt.Sprintf(rec, tc.auto))},
				"GET accounts": {trpcOK(members)},
			})
			r := NewAWSOrganizationConnectResource()
			s := configured(t, r, c)
			prior := connectState()
			prior.AutoOnboard = types.BoolValue(tc.priorAuto)
			prior.IncludedAccountIDs = strList(tc.included...)
			prior.ExcludedAccountIDs = strList(tc.excluded...)

			state, diags := doRead(t, r, s, prior)
			requireNoDiags(t, diags)
			var got AWSOrganizationConnectResourceModel
			getState(t, state, &got)
			check := func(attr string, l types.List, before []string, want string) {
				if want == "-" {
					want = strings.Join(before, ",")
				}
				if g := strings.Join(listStrings(t, l), ","); g != want {
					t.Errorf("%s = %q, want %q", attr, g, want)
				}
			}
			check("included_account_ids", got.IncludedAccountIDs, tc.included, tc.wantIncluded)
			check("excluded_account_ids", got.ExcludedAccountIDs, tc.excluded, tc.wantExcluded)
			if got.AutoOnboard.ValueBool() != tc.wantAuto {
				t.Errorf("auto_onboard = %v, want %v", got.AutoOnboard, tc.wantAuto)
			}
		})
	}
}

func TestConnectReadSkipsAccountChoiceForLargeOrganizations(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{
		"GET get":      {trpcOK(`{"_id":"o1","root_id":"r-1","access":{"ou_ids":["ou-a"]},"realtime_regions":["eu-west-1","us-east-1"],"collector_skip_account_ids":[],"install_done_at":"x","auto_onboard":true}`)},
		"GET accounts": {trpcOK(`{"total":1500,"current":1500,"results":[{"aws_account_id":"111","in_access":true,"selected":false}]}`)},
	})
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	state, diags := doRead(t, r, s, connectState())
	requireNoDiags(t, diags)
	var got AWSOrganizationConnectResourceModel
	getState(t, state, &got)
	if len(got.ExcludedAccountIDs.Elements()) != 0 {
		t.Errorf("excluded_account_ids = %v", got.ExcludedAccountIDs)
	}
}

// An update of a setting other than the account choice sends nothing about the accounts, so accounts Stream
// onboarded automatically stay scanned.
func TestConnectUpdateSendsOnlyChangedSettings(t *testing.T) {
	cases := []struct {
		name string
		edit func(*AWSOrganizationConnectResourceModel)
		want string
	}{
		{"timeout only", func(m *AWSOrganizationConnectResourceModel) { m.TimeoutMinutes = types.Int64Value(90) }, ""},
		{"realtime regions removed (computed lists unknown in the plan)", func(m *AWSOrganizationConnectResourceModel) {
			m.RealtimeRegions = types.ListNull(types.StringType)
			m.EffectiveOrganizationalUnitIDs = types.ListUnknown(types.StringType)
			m.EffectiveRealtimeRegions = types.ListUnknown(types.StringType)
			m.CollectorSkipAccountIDs = types.ListUnknown(types.StringType)
		}, ""},
		{"realtime regions", func(m *AWSOrganizationConnectResourceModel) { m.RealtimeRegions = strList("us-east-1") }, "POST saveRealtimeRegions"},
		{"auto_onboard", func(m *AWSOrganizationConnectResourceModel) { m.AutoOnboard = types.BoolValue(false) }, "POST saveSelection"},
		{"excluded list", func(m *AWSOrganizationConnectResourceModel) { m.ExcludedAccountIDs = strList("222") }, "GET accounts,POST saveSelection"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seq := connectedSeq()
			delete(seq, "POST verify")
			accountsSeq(seq, 2)
			f, c := newOrgFake(t, seq)
			r := NewAWSOrganizationConnectResource()
			s := configured(t, r, c)
			plan := connectState()
			tc.edit(&plan)

			state, diags := doUpdate(t, r, s, connectState(), plan)
			requireNoDiags(t, diags)
			if got := strings.Join(f.procedures(), ","); got != tc.want {
				t.Errorf("calls = %q, want %q", got, tc.want)
			}
			var got AWSOrganizationConnectResourceModel
			getState(t, state, &got)
			if got.EffectiveOrganizationalUnitIDs.IsUnknown() || got.EffectiveRealtimeRegions.IsUnknown() || got.CollectorSkipAccountIDs.IsUnknown() {
				t.Errorf("computed values unknown after apply: %+v", got)
			}
		})
	}
}

// included_account_ids is exact: auto_onboard is planned false when it is not set, on create and update.
func TestConnectModifyPlanAutoOnboardOffWithIncludedList(t *testing.T) {
	for name, state := range map[string]*AWSOrganizationConnectResourceModel{"create": nil, "update": func() *AWSOrganizationConnectResourceModel { m := connectState(); return &m }()} {
		t.Run(name, func(t *testing.T) {
			plan := connectState()
			plan.IncludedAccountIDs = strList("111")
			config := plan
			config.AutoOnboard = types.BoolNull()
			if got := runConnectModifyPlanWith(t, plan, config, state); got.AutoOnboard.ValueBool() {
				t.Errorf("auto_onboard = %v, want false", got.AutoOnboard)
			}
			plan.IncludedAccountIDs = strList()
			config.IncludedAccountIDs = strList()
			if got := runConnectModifyPlanWith(t, plan, config, state); !got.AutoOnboard.ValueBool() {
				t.Errorf("without a list auto_onboard = %v, want the default true", got.AutoOnboard)
			}
			plan.IncludedAccountIDs = types.ListUnknown(types.StringType)
			config.IncludedAccountIDs = types.ListUnknown(types.StringType)
			if got := runConnectModifyPlanWith(t, plan, config, state); !got.AutoOnboard.IsUnknown() {
				t.Errorf("list known only at apply: auto_onboard = %v, want unknown", got.AutoOnboard)
			}
		})
	}
}

func TestConnectValidateConfigRefusesAutoOnboardWithIncludedList(t *testing.T) {
	_, c := newOrgFake(t, nil)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	config := connectPlan()
	config.IncludedAccountIDs = strList("111")
	config.AutoOnboard = types.BoolValue(true)
	resp := &resource.ValidateConfigResponse{}
	r.(resource.ResourceWithValidateConfig).ValidateConfig(context.Background(), resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: s, Raw: planOf(t, s, config).Raw}}, resp)
	if !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != "auto_onboard with included_account_ids" {
		t.Fatalf("diags = %v", resp.Diagnostics)
	}
}

// Lists known only at apply skip ValidateConfig: both set is refused before any setting is saved.
func TestConnectRefusesBothListsBeforeSaving(t *testing.T) {
	seq := connectedSeq()
	accountsSeq(seq, 2)
	f, c := newOrgFake(t, seq)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	plan := connectPlan()
	plan.IncludedAccountIDs = strList("111")
	plan.ExcludedAccountIDs = strList("222")
	_, diags := doCreate(t, r, s, plan)
	requireError(t, diags, "not both")
	for _, p := range f.procedures() {
		if strings.HasPrefix(p, "POST save") {
			t.Errorf("calls = %v", f.procedures())
		}
	}
}

// A list known only at plan skips ValidateConfig: auto_onboard = true with it is refused in ModifyPlan.
func TestConnectModifyPlanRefusesAutoOnboardWithIncludedList(t *testing.T) {
	plan := connectState()
	plan.IncludedAccountIDs = strList("111")
	plan.AutoOnboard = types.BoolValue(true)
	config := plan
	config.IncludedAccountIDs = types.ListUnknown(types.StringType)
	_, c := newOrgFake(t, nil)
	r := NewAWSOrganizationConnectResource()
	s := configured(t, r, c)
	resp := &resource.ModifyPlanResponse{Plan: planOf(t, s, plan)}
	r.(resource.ResourceWithModifyPlan).ModifyPlan(context.Background(), resource.ModifyPlanRequest{
		Plan: planOf(t, s, plan), Config: tfsdk.Config{Schema: s, Raw: planOf(t, s, config).Raw}, State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(context.Background()), nil)},
	}, resp)
	if !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != "auto_onboard with included_account_ids" {
		t.Fatalf("diags = %v", resp.Diagnostics)
	}
}
