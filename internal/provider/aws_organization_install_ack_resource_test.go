package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func ackPlan() AWSOrganizationInstallAckResourceModel {
	return AWSOrganizationInstallAckResourceModel{
		OrganizationID:        types.StringValue("o1"),
		InstallStackID:        types.StringValue("arn:stack"),
		InstallParametersHash: types.StringValue("h1"),
		TimeoutMinutes:        types.Int64Value(60),
		MemberCount:           types.Int64Unknown(),
		ScannedAccountCount:   types.Int64Unknown(),
		TemplateUpdates:       types.ListUnknown(templateUpdateType),
		IncludedAccountIDs:    types.ListNull(types.StringType),
		ExcludedAccountIDs:    types.ListNull(types.StringType),
		AutoOnboard:           types.BoolNull(),
	}
}

func ackState() AWSOrganizationInstallAckResourceModel {
	m := ackPlan()
	m.MemberCount = types.Int64Value(1)
	m.ScannedAccountCount = types.Int64Value(1)
	m.TemplateUpdates = types.ListValueMust(templateUpdateType, nil)
	return m
}

const doneRecord = `{"_id":"o1","install_done_at":"2026-11-16T10:00:00Z","install_stack_status":"CREATE_COMPLETE"}`
const pendingJSON = `"pending_change":{"ou_ids":["ou-a"]}`

func TestInstallAckWaitsForInstallDone(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{
		"POST verify": {trpcOK(`{"_id":"o1","install_stack_status":"CREATE_IN_PROGRESS"}`), trpcOK(doneRecord)},
		"GET get":     {trpcOK(`{"_id":"o1"}`), trpcOK(`{"_id":"o1","member_count":12,"scanned_account_count":9}`)},
		"POST sync":   {trpcOK(`{"started":false}`)},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	state, diags := doCreate(t, r, s, ackPlan())
	requireNoDiags(t, diags)
	var got AWSOrganizationInstallAckResourceModel
	getState(t, state, &got)
	if got.MemberCount.ValueInt64() != 12 || got.ScannedAccountCount.ValueInt64() != 9 {
		t.Errorf("counts = %s, %s", got.MemberCount, got.ScannedAccountCount)
	}
	if got.ID.ValueString() != got.OrganizationID.ValueString() || got.ID.IsNull() {
		t.Errorf("id = %s, want the organization id %s", got.ID, got.OrganizationID)
	}
	if got := strings.Join(f.procedures(), ","); got != "POST verify,POST verify,GET get,POST sync,GET get" {
		t.Errorf("calls = %s", got)
	}
	for _, proc := range []string{"verify", "get"} {
		for i := 0; i < 2; i++ {
			if got := jsonOf(t, f.bodyOf(proc, i)); got != `{"id":"o1"}` {
				t.Errorf("%s input %d = %s", proc, i, got)
			}
		}
	}
}

func TestInstallAckStackFailureErrors(t *testing.T) {
	for _, status := range []string{"ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "CREATE_FAILED"} {
		_, c := newOrgFake(t, map[string][]fakeResponse{
			"POST verify": {trpcOK(`{"_id":"o1","install_stack_status":"` + status + `"}`)},
		})
		r := NewAWSOrganizationInstallAckResource()
		s := configured(t, r, c)
		_, diags := doCreate(t, r, s, ackPlan())
		requireError(t, diags, status, "o1")
	}
}

func TestInstallAckInstallTimeoutShowsStatus(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{
		"POST verify": {trpcOK(`{"_id":"o1","install_stack_status":"CREATE_IN_PROGRESS"}`)},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	plan := ackPlan()
	plan.TimeoutMinutes = types.Int64Value(3)
	_, diags := doCreate(t, r, s, plan)
	requireError(t, diags, "o1", "CREATE_IN_PROGRESS", "timed out")
}

func TestInstallAckSyncsWhilePendingChange(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{
		"POST verify": {trpcOK(doneRecord)},
		"GET get": {
			trpcOK(`{"_id":"o1",` + pendingJSON + `}`),
			trpcOK(`{"_id":"o1",` + pendingJSON + `}`),
			trpcOK(`{"_id":"o1","member_count":3}`),
		},
		"POST sync": {trpcOK(`{"started":false}`), trpcOK(`{"started":true}`)},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	_, diags := doCreate(t, r, s, ackPlan())
	requireNoDiags(t, diags)
	if got := strings.Join(f.procedures(), ","); got != "POST verify,GET get,POST sync,GET get,POST sync,GET get" {
		t.Errorf("calls = %s", got)
	}
	if body := f.bodyOf("sync", 0); body["id"] != "o1" {
		t.Errorf("sync body = %v", body)
	}
}

func TestInstallAckSyncsOnceWithoutPendingChange(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{
		"POST verify": {trpcOK(doneRecord)},
		"GET get":     {trpcOK(`{"_id":"o1","member_count":3}`), trpcOK(`{"_id":"o1","member_count":3,"scanned_account_count":2}`)},
		"POST sync":   {trpcOK(`{"started":false}`)},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	state, diags := doCreate(t, r, s, ackPlan())
	requireNoDiags(t, diags)
	if got := strings.Join(f.procedures(), ","); got != "POST verify,GET get,POST sync,GET get" {
		t.Errorf("calls = %s", got)
	}
	var got AWSOrganizationInstallAckResourceModel
	getState(t, state, &got)
	if got.ScannedAccountCount.ValueInt64() != 2 {
		t.Errorf("scanned = %s", got.ScannedAccountCount)
	}
}

func TestInstallAckSyncFailureWithoutPendingChangeIsWarning(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{
		"POST verify": {trpcOK(doneRecord)},
		"GET get":     {trpcOK(`{"_id":"o1","member_count":3}`)},
		"POST sync":   {trpcFail(500, "boom")},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	state, diags := doCreate(t, r, s, ackPlan())
	if diags.HasError() || len(diags.Warnings()) != 1 {
		t.Fatalf("diagnostics: %s", diagsText(diags))
	}
	if !strings.Contains(diagsText(diags), "boom") {
		t.Errorf("warning text: %s", diagsText(diags))
	}
	var got AWSOrganizationInstallAckResourceModel
	getState(t, state, &got)
	if got.MemberCount.ValueInt64() != 3 {
		t.Errorf("state not saved: %s", got.MemberCount)
	}
}

func TestInstallAckPendingAtTimeoutIsWarning(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{
		"POST verify": {trpcOK(doneRecord)},
		"GET get":     {trpcOK(`{"_id":"o1","member_count":3,` + pendingJSON + `}`)},
		"POST sync":   {trpcOK(`{"started":true}`)},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	plan := ackPlan()
	plan.TimeoutMinutes = types.Int64Value(5)
	state, diags := doCreate(t, r, s, plan)
	if diags.HasError() || len(diags.Warnings()) != 1 {
		t.Fatalf("diagnostics: %s", diagsText(diags))
	}
	if !strings.Contains(diagsText(diags), "next hourly sync") {
		t.Errorf("warning text: %s", diagsText(diags))
	}
	var got AWSOrganizationInstallAckResourceModel
	getState(t, state, &got)
	if got.MemberCount.ValueInt64() != 3 {
		t.Errorf("state not saved: %s", got.MemberCount)
	}
}

func TestInstallAckTemplateUpdatesReadRetryToken(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{
		"POST verify": {trpcOK(doneRecord)},
		"GET get": {trpcOK(`{"_id":"o1","template_updates":[` +
			`{"stack":"install","command":"aws cloudformation update-stack --parameters ParameterKey=RetryToken,\"ParameterValue\":\"rev-abc123\""},` +
			`{"stack":"access","command":"no token"}]}`)},
		"POST sync": {trpcOK(`{"started":false}`)},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	state, diags := doCreate(t, r, s, ackPlan())
	requireNoDiags(t, diags)
	var got AWSOrganizationInstallAckResourceModel
	getState(t, state, &got)
	var updates []struct {
		Stack      string `tfsdk:"stack"`
		RetryToken string `tfsdk:"retry_token"`
	}
	requireNoDiags(t, got.TemplateUpdates.ElementsAs(context.Background(), &updates, false))
	if len(updates) != 2 || updates[0].Stack != "install" || updates[0].RetryToken != "rev-abc123" || updates[1].RetryToken != "" {
		t.Errorf("updates = %+v", updates)
	}
}

func TestInstallAckUpdateRunsTheSameWait(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{
		"POST verify": {trpcOK(doneRecord)},
		"GET get":     {trpcOK(`{"_id":"o1"}`), trpcOK(`{"_id":"o1","member_count":7}`)},
		"POST sync":   {trpcOK(`{"started":false}`)},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	plan := ackPlan()
	plan.InstallParametersHash = types.StringValue("h2")
	state, diags := doUpdate(t, r, s, ackState(), plan)
	requireNoDiags(t, diags)
	if got := strings.Join(f.procedures(), ","); got != "POST verify,GET get,POST sync,GET get" {
		t.Errorf("calls = %s", got)
	}
	var got AWSOrganizationInstallAckResourceModel
	getState(t, state, &got)
	if got.InstallParametersHash.ValueString() != "h2" || got.MemberCount.ValueInt64() != 7 {
		t.Errorf("state = %+v", got)
	}
}

func TestInstallAckReadRefreshesTemplateUpdates(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{
		"GET get": {trpcOK(`{"_id":"o1","member_count":5,"scanned_account_count":4,"template_updates":[{"stack":"access","command":"x rev-ff01 y"}]}`)},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	state, diags := doRead(t, r, s, ackState())
	requireNoDiags(t, diags)
	var got AWSOrganizationInstallAckResourceModel
	getState(t, state, &got)
	if got.MemberCount.ValueInt64() != 5 || len(got.TemplateUpdates.Elements()) != 1 {
		t.Errorf("state = %+v", got)
	}
	if got.ID.ValueString() != "o1" {
		t.Errorf("id = %s, want o1 set on refresh of an older state", got.ID)
	}
	if !strings.Contains(got.TemplateUpdates.Elements()[0].String(), "rev-ff01") {
		t.Errorf("update = %s", got.TemplateUpdates.Elements()[0])
	}
}

func TestInstallAckReadGoneRemovesState(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{"GET get": {trpcFail(404, "not found")}})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	state, diags := doRead(t, r, s, ackState())
	requireNoDiags(t, diags)
	if !state.Raw.IsNull() {
		t.Error("state not removed")
	}
}

func TestInstallAckRetriesTransientErrors(t *testing.T) {
	ok := map[string][]fakeResponse{
		"POST verify": {trpcOK(doneRecord)},
		"GET get":     {trpcOK(`{"_id":"o1","member_count":3}`)},
		"POST sync":   {trpcOK(`{"started":false}`)},
	}
	cases := []struct {
		name, key string
		seq       []fakeResponse
		wantErr   string
		wantCalls int
	}{
		{"verify transient then success", "POST verify", []fakeResponse{trpcFail(502, "bad gateway"), trpcOK(doneRecord)}, "", 2},
		{"verify three in a row", "POST verify", []fakeResponse{trpcFail(503, "unavailable")}, "503", 3},
		{"verify client error at once", "POST verify", []fakeResponse{trpcFail(403, "forbidden")}, "403", 1},
		{"get transient then success", "GET get", []fakeResponse{trpcFail(500, "boom"), trpcOK(`{"_id":"o1","member_count":3}`)}, "", 3},
		{"get three in a row", "GET get", []fakeResponse{trpcFail(503, "unavailable")}, "503", 3},
		{"get client error at once", "GET get", []fakeResponse{trpcFail(404, "not found")}, "404", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seq := map[string][]fakeResponse{}
			for k, v := range ok {
				seq[k] = v
			}
			seq[tc.key] = tc.seq
			f, c := newOrgFake(t, seq)
			r := NewAWSOrganizationInstallAckResource()
			s := configured(t, r, c)
			_, diags := doCreate(t, r, s, ackPlan())
			if tc.wantErr == "" {
				requireNoDiags(t, diags)
			} else {
				requireError(t, diags, "o1", tc.wantErr)
			}
			n := 0
			for _, p := range f.procedures() {
				if p == tc.key {
					n++
				}
			}
			if n != tc.wantCalls {
				t.Errorf("%s calls = %d, want %d: %v", tc.key, n, tc.wantCalls, f.procedures())
			}
		})
	}
}

func TestInstallAckSyncFailuresCountedAfterGetSuccess(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{
		"POST verify": {trpcOK(doneRecord)},
		"GET get":     {trpcOK(`{"_id":"o1",` + pendingJSON + `}`)},
		"POST sync":   {trpcFail(503, "unavailable")},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	_, diags := doCreate(t, r, s, ackPlan())
	requireError(t, diags, "pending change", "o1", "503")
	syncs := 0
	for _, p := range f.procedures() {
		if p == "POST sync" {
			syncs++
		}
	}
	if syncs != 3 {
		t.Errorf("sync calls = %d, want 3: %v", syncs, f.procedures())
	}
}

// Stream selects an added OU's accounts when the pending change is applied: with a list set, the ack unselects
// again the accounts the list leaves out, and selects nothing.
func TestInstallAckUnselectsAfterThePendingChange(t *testing.T) {
	cases := []struct {
		name               string
		included, excluded types.List
		auto               bool
		want               string
	}{
		{"included", strList("111"), strList(), true, `{"auto_onboard":false,"id":"o1","select_all":false,"ticked_account_ids":[],"unticked_account_ids":["222"]}`},
		{"excluded", strList(), strList("222"), true, `{"auto_onboard":true,"id":"o1","select_all":false,"ticked_account_ids":[],"unticked_account_ids":["222"]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, c := newOrgFake(t, map[string][]fakeResponse{
				"POST verify":        {trpcOK(doneRecord)},
				"GET get":            {trpcOK(`{"_id":"o1",` + pendingJSON + `}`), trpcOK(`{"_id":"o1","member_count":3}`)},
				"POST sync":          {trpcOK(`{"started":true}`)},
				"GET accounts":       {trpcOK(`{"results":[{"aws_account_id":"111"},{"aws_account_id":"222"}],"total":2,"current":2}`)},
				"POST saveSelection": {trpcOK(savedRecord)},
			})
			r := NewAWSOrganizationInstallAckResource()
			s := configured(t, r, c)
			plan := ackPlan()
			plan.IncludedAccountIDs, plan.ExcludedAccountIDs, plan.AutoOnboard = tc.included, tc.excluded, types.BoolValue(tc.auto)
			_, diags := doCreate(t, r, s, plan)
			requireNoDiags(t, diags)
			if got := strings.Join(f.procedures(), ","); got != "POST verify,GET get,POST sync,GET get,GET get,GET accounts,POST saveSelection,GET get" {
				t.Errorf("calls = %s", got)
			}
			if got := jsonOf(t, f.bodyOf("saveSelection", 0)); got != tc.want {
				t.Errorf("saveSelection = %s", got)
			}
		})
	}
}

// Without a list there is nothing to unselect: no account choice is sent (no select_all on an unrelated update).
func TestInstallAckWithoutListsSendsNoAccountChoice(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{
		"POST verify": {trpcOK(doneRecord)},
		"GET get":     {trpcOK(`{"_id":"o1","member_count":3}`), trpcOK(`{"_id":"o1","member_count":3}`)},
		"POST sync":   {trpcOK(`{"started":false}`)},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	plan := ackPlan()
	plan.IncludedAccountIDs, plan.ExcludedAccountIDs, plan.AutoOnboard = strList(), strList(), types.BoolValue(false)
	_, diags := doCreate(t, r, s, plan)
	requireNoDiags(t, diags)
	if got := strings.Join(f.procedures(), ","); got != "POST verify,GET get,POST sync,GET get" {
		t.Errorf("calls = %s", got)
	}
}

// With a list, a change still pending at the timeout is an error: Stream selects the added OU's accounts later.
func TestInstallAckPendingAtTimeoutWithListErrors(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{
		"POST verify": {trpcOK(doneRecord)},
		"GET get":     {trpcOK(`{"_id":"o1",` + pendingJSON + `}`)},
		"POST sync":   {trpcOK(`{"started":true}`)},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	plan := ackPlan()
	plan.TimeoutMinutes = types.Int64Value(3)
	plan.IncludedAccountIDs, plan.AutoOnboard = strList("111"), types.BoolValue(false)
	_, diags := doCreate(t, r, s, plan)
	requireError(t, diags, "o1", "still has a pending change", "Apply again")
	for _, p := range f.procedures() {
		if p == "POST saveSelection" {
			t.Errorf("calls = %v", f.procedures())
		}
	}
}

func TestInstallAckRefusesBothLists(t *testing.T) {
	f, c := newOrgFake(t, nil)
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	plan := ackPlan()
	plan.IncludedAccountIDs, plan.ExcludedAccountIDs, plan.AutoOnboard = strList("111"), strList("222"), types.BoolValue(false)
	resp := &resource.ValidateConfigResponse{}
	r.(resource.ResourceWithValidateConfig).ValidateConfig(context.Background(), resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: s, Raw: planOf(t, s, plan).Raw}}, resp)
	if !resp.Diagnostics.HasError() || resp.Diagnostics.Errors()[0].Summary() != "Conflicting account lists" {
		t.Fatalf("validate diags = %v", resp.Diagnostics)
	}
	// Known only at apply: refused before any call.
	_, diags := doCreate(t, r, s, plan)
	requireError(t, diags, "not both")
	if len(f.procedures()) != 0 {
		t.Errorf("calls = %v", f.procedures())
	}
}

// auto_onboard unset with excluded_account_ids keeps the organization's setting.
func TestInstallAckKeepsTheOrganizationAutoOnboard(t *testing.T) {
	for _, tc := range []struct {
		get, want string
		ok        bool
	}{
		{`{"_id":"o1","member_count":3,"auto_onboard":true}`, `"auto_onboard":true`, true},
		{`{"_id":"o1","member_count":3,"auto_onboard":false}`, `"auto_onboard":false`, true},
		{`{"_id":"o1","member_count":3}`, "", false},
	} {
		f, c := newOrgFake(t, map[string][]fakeResponse{
			"POST verify":        {trpcOK(doneRecord)},
			"GET get":            {trpcOK(`{"_id":"o1",` + pendingJSON + `}`), trpcOK(tc.get)},
			"POST sync":          {trpcOK(`{"started":true}`)},
			"GET accounts":       {trpcOK(`{"results":[{"aws_account_id":"111"},{"aws_account_id":"222"}],"total":2,"current":2}`)},
			"POST saveSelection": {trpcOK(savedRecord)},
		})
		r := NewAWSOrganizationInstallAckResource()
		s := configured(t, r, c)
		plan := ackPlan()
		plan.ExcludedAccountIDs = strList("222")
		_, diags := doCreate(t, r, s, plan)
		if !tc.ok {
			requireError(t, diags, "auto_onboard")
			continue
		}
		requireNoDiags(t, diags)
		if got := jsonOf(t, f.bodyOf("saveSelection", 0)); !strings.Contains(got, tc.want) {
			t.Errorf("saveSelection = %s, want %s", got, tc.want)
		}
	}
}

// The final sync finds a pending change: with a list, an error (Stream selects the OU's accounts after this).
func TestInstallAckPendingAfterFinalSyncWithListErrors(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{
		"POST verify": {trpcOK(doneRecord)},
		"GET get":     {trpcOK(`{"_id":"o1"}`), trpcOK(`{"_id":"o1",` + pendingJSON + `}`)},
		"POST sync":   {trpcOK(`{"started":false}`)},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	plan := ackPlan()
	plan.IncludedAccountIDs, plan.AutoOnboard = strList("111"), types.BoolValue(false)
	_, diags := doCreate(t, r, s, plan)
	requireError(t, diags, "o1", "new pending change", "Apply again")
	for _, p := range f.procedures() {
		if p == "POST saveSelection" {
			t.Errorf("calls = %v", f.procedures())
		}
	}
}

// The counts are read again after the unselect.
func TestInstallAckCountsAfterTheUnselect(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{
		"POST verify":        {trpcOK(doneRecord)},
		"GET get":            {trpcOK(`{"_id":"o1",` + pendingJSON + `}`), trpcOK(`{"_id":"o1","scanned_account_count":5}`), trpcOK(`{"_id":"o1","scanned_account_count":1}`)},
		"POST sync":          {trpcOK(`{"started":true}`)},
		"GET accounts":       {trpcOK(`{"results":[{"aws_account_id":"111"},{"aws_account_id":"222"}],"total":2,"current":2}`)},
		"POST saveSelection": {trpcOK(savedRecord)},
	})
	r := NewAWSOrganizationInstallAckResource()
	s := configured(t, r, c)
	plan := ackPlan()
	plan.IncludedAccountIDs, plan.AutoOnboard = strList("111"), types.BoolValue(false)
	state, diags := doCreate(t, r, s, plan)
	requireNoDiags(t, diags)
	var got AWSOrganizationInstallAckResourceModel
	getState(t, state, &got)
	if got.ScannedAccountCount.ValueInt64() != 1 {
		t.Errorf("scanned = %s, want the count after the unselect", got.ScannedAccountCount)
	}
}

// With a list, a failed final sync or refresh is an error and nothing is unselected (the next apply retries).
func TestInstallAckFinalSyncFailureWithListErrors(t *testing.T) {
	for name, seq := range map[string]map[string][]fakeResponse{
		"sync":    {"POST verify": {trpcOK(doneRecord)}, "GET get": {trpcOK(`{"_id":"o1"}`)}, "POST sync": {trpcFail(400, "boom")}},
		"refresh": {"POST verify": {trpcOK(doneRecord)}, "GET get": {trpcOK(`{"_id":"o1"}`), trpcFail(400, "boom")}, "POST sync": {trpcOK(`{"started":false}`)}},
	} {
		t.Run(name, func(t *testing.T) {
			f, c := newOrgFake(t, seq)
			r := NewAWSOrganizationInstallAckResource()
			s := configured(t, r, c)
			plan := ackPlan()
			plan.IncludedAccountIDs, plan.AutoOnboard = strList("111"), types.BoolValue(false)
			_, diags := doCreate(t, r, s, plan)
			requireError(t, diags, "o1", "boom")
			for _, p := range f.procedures() {
				if p == "POST saveSelection" {
					t.Errorf("calls = %v", f.procedures())
				}
			}
		})
	}
}

// With a list, the ack waits until no sync runs, then unselects; a sync still running at the timeout, or a
// pending change it leaves, is an error and nothing is unselected.
func TestInstallAckWaitsForTheSyncBeforeTheUnselect(t *testing.T) {
	cases := []struct {
		name     string
		gets     []fakeResponse
		timeout  int64
		wantErr  string
		wantSave bool
	}{
		{"sync ends", []fakeResponse{trpcOK(`{"_id":"o1"}`), trpcOK(`{"_id":"o1","syncing":true}`), trpcOK(`{"_id":"o1"}`)}, 60, "", true},
		{"sync still running", []fakeResponse{trpcOK(`{"_id":"o1"}`), trpcOK(`{"_id":"o1","syncing":true}`)}, 3, "timed out", false},
		{"sync leaves a pending change", []fakeResponse{trpcOK(`{"_id":"o1"}`), trpcOK(`{"_id":"o1","syncing":true}`), trpcOK(`{"_id":"o1",` + pendingJSON + `}`)}, 60, "new pending change", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, c := newOrgFake(t, map[string][]fakeResponse{
				"POST verify":        {trpcOK(doneRecord)},
				"GET get":            tc.gets,
				"POST sync":          {trpcOK(`{"started":false}`)},
				"GET accounts":       {trpcOK(`{"results":[{"aws_account_id":"111"},{"aws_account_id":"222"}],"total":2,"current":2}`)},
				"POST saveSelection": {trpcOK(savedRecord)},
			})
			r := NewAWSOrganizationInstallAckResource()
			s := configured(t, r, c)
			plan := ackPlan()
			plan.TimeoutMinutes = types.Int64Value(tc.timeout)
			plan.IncludedAccountIDs, plan.AutoOnboard = strList("111"), types.BoolValue(false)
			_, diags := doCreate(t, r, s, plan)
			if tc.wantErr == "" {
				requireNoDiags(t, diags)
			} else {
				requireError(t, diags, "o1", tc.wantErr, "Apply again")
			}
			saved := false
			for _, p := range f.procedures() {
				saved = saved || p == "POST saveSelection"
			}
			if saved != tc.wantSave {
				t.Errorf("saveSelection sent = %v, calls = %v", saved, f.procedures())
			}
		})
	}
}
