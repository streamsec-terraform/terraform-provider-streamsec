package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

const readStackKey = "GET /trpc/integrations.log_sources.readStack"

func logSourceAckPlan() AWSLogSourceInstallAckResourceModel {
	return AWSLogSourceInstallAckResourceModel{
		ID:             types.StringUnknown(),
		LogSourceID:    types.StringValue("ls1"),
		Triggers:       types.MapNull(types.StringType),
		TimeoutMinutes: types.Int64Value(30),
		StackStatus:    types.StringUnknown(),
	}
}

func stackAnswer(state, stackState, status, extra string) string {
	return `{"state":"` + state + `","stack":{"stack_state":"` + stackState + `","status":"` + status + `"` + extra + `}}`
}

func TestLogSourceInstallAckWaitsUntilInstalled(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{readStackKey: {
		trpcOK(stackAnswer("found", "creating", "CREATE_IN_PROGRESS", "")),
		trpcOK(stackAnswer("found", "creating", "CREATE_IN_PROGRESS", "")),
		trpcOK(stackAnswer("found", "installed", "CREATE_COMPLETE", `,"instances":[{"region":"eu-west-1","state":"added"}]`)),
	}})
	r := NewAWSLogSourceInstallAckResource()
	s := configured(t, r, c)
	state, diags := doCreate(t, r, s, logSourceAckPlan())
	requireNoDiags(t, diags)
	var got AWSLogSourceInstallAckResourceModel
	getState(t, state, &got)
	if got.ID.ValueString() != "ls1" || got.StackStatus.ValueString() != "CREATE_COMPLETE" {
		t.Errorf("state = %+v", got)
	}
	if n := len(f.procedures()); n != 3 {
		t.Errorf("calls = %d", n)
	}
}

func TestLogSourceInstallAckWaitsForInstances(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{readStackKey: {
		trpcOK(stackAnswer("found", "installed", "CREATE_COMPLETE", `,"instances":[{"region":"eu-west-1","state":"creating"}]`)),
		trpcOK(stackAnswer("found", "installed", "CREATE_COMPLETE", `,"instances":[{"region":"eu-west-1","state":"added"}]`)),
	}})
	r := NewAWSLogSourceInstallAckResource()
	s := configured(t, r, c)
	_, diags := doCreate(t, r, s, logSourceAckPlan())
	requireNoDiags(t, diags)
	if n := len(f.procedures()); n != 2 {
		t.Errorf("calls = %d", n)
	}
}

func TestLogSourceInstallAckFailedStackErrors(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{readStackKey: {
		trpcOK(stackAnswer("found", "failed", "ROLLBACK_COMPLETE", `,"failure":"the role already exists"`)),
	}})
	r := NewAWSLogSourceInstallAckResource()
	s := configured(t, r, c)
	_, diags := doCreate(t, r, s, logSourceAckPlan())
	requireError(t, diags, "ls1", "the role already exists")
}

func TestLogSourceInstallAckFailedInstanceErrors(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{readStackKey: {
		trpcOK(stackAnswer("found", "installed", "CREATE_COMPLETE",
			`,"instances":[{"region":"us-east-1","state":"added"},{"region":"eu-west-1","state":"failed","reason":"access_denied"}]`)),
	}})
	r := NewAWSLogSourceInstallAckResource()
	s := configured(t, r, c)
	_, diags := doCreate(t, r, s, logSourceAckPlan())
	requireError(t, diags, "eu-west-1", "access_denied")
}

func TestLogSourceInstallAckUnknownIsWarningAfterGrace(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{readStackKey: {
		trpcOK(`{"state":"unknown","stack":null}`),
	}})
	r := NewAWSLogSourceInstallAckResource()
	s := configured(t, r, c)
	state, diags := doCreate(t, r, s, logSourceAckPlan())
	if diags.HasError() || len(diags.Warnings()) != 1 {
		t.Fatalf("diagnostics: %s", diagsText(diags))
	}
	if text := diagsText(diags); !strings.Contains(text, "not checked") || strings.Contains(text, "eks_org") {
		t.Errorf("warning text: %s", text)
	}
	if n := len(f.procedures()); n != 3 {
		t.Errorf("calls = %d, want 3", n)
	}
	var got AWSLogSourceInstallAckResourceModel
	getState(t, state, &got)
	if got.ID.ValueString() != "ls1" || got.StackStatus.ValueString() != "unknown" {
		t.Errorf("state = %+v", got)
	}
}

func TestLogSourceInstallAckShortUnknownKeepsWaiting(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{readStackKey: {
		trpcOK(`{"state":"unknown","stack":null}`),
		trpcOK(`{"state":"unknown","stack":null}`),
		trpcOK(stackAnswer("found", "installed", "CREATE_COMPLETE", `,"instances":[]`)),
	}})
	r := NewAWSLogSourceInstallAckResource()
	s := configured(t, r, c)
	state, diags := doCreate(t, r, s, logSourceAckPlan())
	requireNoDiags(t, diags)
	var got AWSLogSourceInstallAckResourceModel
	getState(t, state, &got)
	if got.StackStatus.ValueString() != "CREATE_COMPLETE" || len(f.procedures()) != 3 {
		t.Errorf("state = %+v, calls = %d", got, len(f.procedures()))
	}
}

func TestLogSourceInstallAckTransientErrors(t *testing.T) {
	t.Run("retried", func(t *testing.T) {
		f, c := newOrgFake(t, map[string][]fakeResponse{readStackKey: {
			trpcFail(503, "unavailable"),
			trpcFail(500, "boom"),
			trpcOK(stackAnswer("found", "installed", "CREATE_COMPLETE", `,"instances":[]`)),
		}})
		r := NewAWSLogSourceInstallAckResource()
		s := configured(t, r, c)
		_, diags := doCreate(t, r, s, logSourceAckPlan())
		requireNoDiags(t, diags)
		if n := len(f.procedures()); n != 3 {
			t.Errorf("calls = %d", n)
		}
	})
	t.Run("three in a row fail", func(t *testing.T) {
		f, c := newOrgFake(t, map[string][]fakeResponse{readStackKey: {trpcFail(503, "unavailable")}})
		r := NewAWSLogSourceInstallAckResource()
		s := configured(t, r, c)
		_, diags := doCreate(t, r, s, logSourceAckPlan())
		requireError(t, diags, "ls1", "503")
		if n := len(f.procedures()); n != 3 {
			t.Errorf("calls = %d, want 3", n)
		}
	})
	t.Run("client error fails at once", func(t *testing.T) {
		f, c := newOrgFake(t, map[string][]fakeResponse{readStackKey: {trpcFail(404, "not found")}})
		r := NewAWSLogSourceInstallAckResource()
		s := configured(t, r, c)
		_, diags := doCreate(t, r, s, logSourceAckPlan())
		requireError(t, diags, "ls1", "404")
		if n := len(f.procedures()); n != 1 {
			t.Errorf("calls = %d, want 1", n)
		}
	})
}

func TestLogSourceInstallAckFoundInInventory(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{readStackKey: {
		trpcOK(`{"state":"found","stack":null,"found_in":[{"aws_account_id":"123456789012","region":"us-east-1"}]}`),
	}})
	r := NewAWSLogSourceInstallAckResource()
	s := configured(t, r, c)
	state, diags := doCreate(t, r, s, logSourceAckPlan())
	if diags.HasError() || len(diags.Warnings()) != 1 || !strings.Contains(diagsText(diags), "StackSet") {
		t.Fatalf("diagnostics: %s", diagsText(diags))
	}
	var got AWSLogSourceInstallAckResourceModel
	getState(t, state, &got)
	if got.StackStatus.ValueString() != "found_in_inventory" || len(f.procedures()) != 1 {
		t.Errorf("state = %+v, calls = %d", got, len(f.procedures()))
	}
}

func TestLogSourceInstallAckNullInstancesKeepsWaiting(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{readStackKey: {
		trpcOK(stackAnswer("found", "installed", "CREATE_COMPLETE", `,"instances":null`)),
		trpcOK(stackAnswer("found", "installed", "CREATE_COMPLETE", `,"instances":[{"region":"eu-west-1","state":"added"}]`)),
	}})
	r := NewAWSLogSourceInstallAckResource()
	s := configured(t, r, c)
	_, diags := doCreate(t, r, s, logSourceAckPlan())
	requireNoDiags(t, diags)
	if n := len(f.procedures()); n != 2 {
		t.Errorf("calls = %d, want 2", n)
	}
}

func TestLogSourceInstallAckTimeout(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{readStackKey: {
		trpcOK(stackAnswer("found", "creating", "CREATE_IN_PROGRESS", "")),
	}})
	r := NewAWSLogSourceInstallAckResource()
	s := configured(t, r, c)
	plan := logSourceAckPlan()
	plan.TimeoutMinutes = types.Int64Value(3)
	_, diags := doCreate(t, r, s, plan)
	requireError(t, diags, "ls1", "CREATE_IN_PROGRESS", "timed out")
}

func TestLogSourceInstallAckTriggersChangeWaitsAgain(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{readStackKey: {
		trpcOK(stackAnswer("found", "creating", "UPDATE_IN_PROGRESS", "")),
		trpcOK(stackAnswer("found", "installed", "UPDATE_COMPLETE", `,"instances":[]`)),
	}})
	r := NewAWSLogSourceInstallAckResource()
	s := configured(t, r, c)
	prior := logSourceAckPlan()
	prior.ID = types.StringValue("ls1")
	prior.StackStatus = types.StringValue("CREATE_COMPLETE")
	prior.Triggers = types.MapValueMust(types.StringType, map[string]attr.Value{"v": types.StringValue("1")})
	plan := prior
	plan.Triggers = types.MapValueMust(types.StringType, map[string]attr.Value{"v": types.StringValue("2")})
	plan.StackStatus = types.StringUnknown()
	state, diags := doUpdate(t, r, s, prior, plan)
	requireNoDiags(t, diags)
	var got AWSLogSourceInstallAckResourceModel
	getState(t, state, &got)
	if got.StackStatus.ValueString() != "UPDATE_COMPLETE" || len(f.procedures()) != 2 {
		t.Errorf("state = %+v, calls = %d", got, len(f.procedures()))
	}
}

func TestLogSourceInstallAckReadAndDeleteCallNothing(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{})
	r := NewAWSLogSourceInstallAckResource()
	s := configured(t, r, c)
	prior := logSourceAckPlan()
	prior.ID = types.StringValue("ls1")
	prior.StackStatus = types.StringValue("CREATE_COMPLETE")
	_, diags := doRead(t, r, s, prior)
	requireNoDiags(t, diags)
	requireNoDiags(t, doDelete(t, r, s, prior))
	if n := len(f.procedures()); n != 0 {
		t.Errorf("calls = %d", n)
	}
}
