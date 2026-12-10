package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const testStackLink = "https://console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/quickcreate?templateURL=https%3A%2F%2Fb.s3.amazonaws.com%2Faws-org-access-latest.yaml&stackName=StreamSecurity-AB12CD&param_ExternalId=EXT12345&param_Suffix=AB12CD&param_CollectionToken=tok%2B1&param_StreamAccountId=624907860825&param_StreamApiUrl=https%3A%2F%2Fx.streamsec.io&param_ArtifactBucketPrefix=prod-lightlytics&param_CFTBucketName=prod-lightlytics-public-cloudformation"

func TestParseStackLinkReadsAllValues(t *testing.T) {
	got, err := parseStackLink(testStackLink)
	if err != nil {
		t.Fatal(err)
	}
	want := stackValues{
		ExternalID: "EXT12345", StreamAccountID: "624907860825", Suffix: "AB12CD", CollectionToken: "tok+1",
		StreamAPIURL: "https://x.streamsec.io", ArtifactBucketPrefix: "prod-lightlytics",
		CFTBucketName: "prod-lightlytics-public-cloudformation",
	}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if _, err := parseStackLink(strings.Replace(testStackLink, "param_CollectionToken=tok%2B1&", "", 1)); err == nil {
		t.Error("want an error for a link without the collection token")
	}
}

func TestParseStackLinkErrorsNeverEchoTheLink(t *testing.T) {
	const secret = "SECRET-TOKEN-VALUE"
	for name, link := range map[string]string{
		"bad url":        "https://console.aws.amazon.com/%zz#/stacks/quickcreate?param_CollectionToken=" + secret,
		"bad escape":     "https://console.aws.amazon.com/home#/stacks/quickcreate?param_CollectionToken=" + secret + "%zz",
		"semicolon":      "https://console.aws.amazon.com/home#/stacks/quickcreate?param_CollectionToken=" + secret + ";x=1",
		"missing param":  "https://console.aws.amazon.com/home#/stacks/quickcreate?param_CollectionToken=" + secret,
		"no quickcreate": "https://console.aws.amazon.com/home#/stacks?param_CollectionToken=" + secret,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseStackLink(link)
			if err == nil {
				t.Fatal("want an error")
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error echoes the token: %s", err)
			}
		})
	}
}

func orgModel() AWSOrganizationResourceModel {
	return AWSOrganizationResourceModel{
		DisplayName:          types.StringValue("Acme"),
		ManagementAccountID:  types.StringValue("123456789012"),
		StackRegion:          types.StringValue("us-east-1"),
		ManagementCollector:  types.BoolValue(true),
		RegionsToSkip:        types.SetNull(types.StringType),
		ID:                   types.StringUnknown(),
		Suffix:               types.StringUnknown(),
		RoleName:             types.StringUnknown(),
		ExternalID:           types.StringUnknown(),
		CollectionToken:      types.StringUnknown(),
		StreamAccountID:      types.StringUnknown(),
		StreamAPIURL:         types.StringUnknown(),
		CFTBucketName:        types.StringUnknown(),
		ArtifactBucketPrefix: types.StringUnknown(),
		Status:               types.StringUnknown(),
	}
}

func orgState() AWSOrganizationResourceModel {
	m := orgModel()
	m.ID = types.StringValue("o1")
	m.Suffix = types.StringValue("AB12CD")
	m.RoleName = types.StringValue("StreamSecurity-AB12CD")
	m.ExternalID = types.StringValue("EXT12345")
	m.CollectionToken = types.StringValue("tok+1")
	m.StreamAccountID = types.StringValue("624907860825")
	m.StreamAPIURL = types.StringValue("https://x.streamsec.io")
	m.CFTBucketName = types.StringValue("cft")
	m.ArtifactBucketPrefix = types.StringValue("prod")
	m.Status = types.StringValue("PENDING_DEPLOY")
	return m
}

func createdRecord(link string) string {
	rec := `{"_id":"o1","status":"PENDING_DEPLOY","role_name":"StreamSecurity-AB12CD"`
	if link != "" {
		rec += `,"stack_link":"` + link + `"`
	}
	return rec + `}`
}

func TestOrgCreateStoresStackValues(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{"POST create": {trpcOK(createdRecord(testStackLink))}})
	r := NewAWSOrganizationResource()
	s := configured(t, r, c)
	m := orgModel()
	m.RegionsToSkip = stringSet("ap-east-1")

	state, diags := doCreate(t, r, s, m)
	requireNoDiags(t, diags)

	body := f.bodyOf("create", 0)
	if body["display_name"] != "Acme" || body["management_account_id"] != "123456789012" ||
		body["stack_region"] != "us-east-1" || body["management_collector"] != true {
		t.Errorf("create body = %v", body)
	}
	if jsonOf(t, body["regions_to_skip"]) != `["ap-east-1"]` {
		t.Errorf("regions_to_skip = %v", body["regions_to_skip"])
	}
	var got AWSOrganizationResourceModel
	getState(t, state, &got)
	for name, pair := range map[string][2]string{
		"id": {got.ID.ValueString(), "o1"}, "suffix": {got.Suffix.ValueString(), "AB12CD"},
		"role_name": {got.RoleName.ValueString(), "StreamSecurity-AB12CD"}, "external_id": {got.ExternalID.ValueString(), "EXT12345"},
		"collection_token": {got.CollectionToken.ValueString(), "tok+1"}, "stream_account_id": {got.StreamAccountID.ValueString(), "624907860825"},
		"cft_bucket_name":        {got.CFTBucketName.ValueString(), "prod-lightlytics-public-cloudformation"},
		"artifact_bucket_prefix": {got.ArtifactBucketPrefix.ValueString(), "prod-lightlytics"},
		"stream_api_url":         {got.StreamAPIURL.ValueString(), "https://x.streamsec.io"},
		"status":                 {got.Status.ValueString(), "PENDING_DEPLOY"},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s = %q, want %q", name, pair[0], pair[1])
		}
	}
}

func TestOrgCreateNullRegionsToSkipSendsEmptyList(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{"POST create": {trpcOK(createdRecord(testStackLink))}})
	r := NewAWSOrganizationResource()
	s := configured(t, r, c)

	_, diags := doCreate(t, r, s, orgModel())
	requireNoDiags(t, diags)

	if got := jsonOf(t, f.bodyOf("create", 0)["regions_to_skip"]); got != "[]" {
		t.Errorf("regions_to_skip = %s, want []", got)
	}
}

func TestOrgCreateWithoutStackLinkDeletesAndErrors(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{
		"POST create": {trpcOK(createdRecord(""))},
		"POST delete": {trpcOK(`{"deleted":true}`)},
	})
	r := NewAWSOrganizationResource()
	s := configured(t, r, c)

	_, diags := doCreate(t, r, s, orgModel())

	requireError(t, diags, "full access")
	if got := strings.Join(f.procedures(), ","); got != "POST create,POST delete" {
		t.Errorf("calls = %s", got)
	}
	if got := jsonOf(t, f.bodyOf("delete", 0)); got != `{"id":"o1","remove_accounts":false}` {
		t.Errorf("delete body = %s", got)
	}
}

func TestOrgCreateConflictNamesTheAccount(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{"POST create": {trpcFail(409, "Management account 123456789012 is already connected")}})
	r := NewAWSOrganizationResource()
	s := configured(t, r, c)

	_, diags := doCreate(t, r, s, orgModel())

	requireError(t, diags, "123456789012")
}

func TestOrgUpdateRegionsToSkipSaves(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{"POST saveRegionsToSkip": {trpcOK(`{"_id":"o1"}`)}})
	r := NewAWSOrganizationResource()
	s := configured(t, r, c)
	plan := orgState()
	plan.RegionsToSkip = stringSet("ap-east-1")

	state, diags := doUpdate(t, r, s, orgState(), plan)
	requireNoDiags(t, diags)

	if got := jsonOf(t, f.bodyOf("saveRegionsToSkip", 0)); got != `{"id":"o1","regions_to_skip":["ap-east-1"]}` {
		t.Errorf("body = %s", got)
	}
	var got AWSOrganizationResourceModel
	getState(t, state, &got)
	if strings.Join(setStrings(t, got.RegionsToSkip), ",") != "ap-east-1" {
		t.Errorf("state regions_to_skip = %v", got.RegionsToSkip)
	}
}

func TestOrgModifyPlanRefusesImmutableChanges(t *testing.T) {
	changes := map[string]func(*AWSOrganizationResourceModel){
		"display_name":          func(m *AWSOrganizationResourceModel) { m.DisplayName = types.StringValue("Other") },
		"management_account_id": func(m *AWSOrganizationResourceModel) { m.ManagementAccountID = types.StringValue("999999999999") },
		"stack_region":          func(m *AWSOrganizationResourceModel) { m.StackRegion = types.StringValue("eu-west-1") },
		"management_collector":  func(m *AWSOrganizationResourceModel) { m.ManagementCollector = types.BoolValue(false) },
	}
	for attrName, change := range changes {
		t.Run(attrName, func(t *testing.T) {
			f, c := newOrgFake(t, nil)
			r := NewAWSOrganizationResource()
			s := configured(t, r, c)
			plan := orgState()
			change(&plan)
			resp := &resource.ModifyPlanResponse{Plan: planOf(t, s, plan)}
			r.(resource.ResourceWithModifyPlan).ModifyPlan(context.Background(), resource.ModifyPlanRequest{
				Plan: planOf(t, s, plan), State: stateOf(t, s, orgState()),
			}, resp)
			requireError(t, resp.Diagnostics, attrName)
			if len(f.procedures()) != 0 {
				t.Errorf("API calls made: %v", f.procedures())
			}
		})
	}
}

func TestOrgModifyPlanAllowsUnknownPlannedValues(t *testing.T) {
	_, c := newOrgFake(t, nil)
	r := NewAWSOrganizationResource()
	s := configured(t, r, c)
	plan := orgState()
	plan.DisplayName = types.StringUnknown()
	plan.ManagementAccountID = types.StringUnknown()
	plan.StackRegion = types.StringUnknown()
	resp := &resource.ModifyPlanResponse{Plan: planOf(t, s, plan)}
	r.(resource.ResourceWithModifyPlan).ModifyPlan(context.Background(), resource.ModifyPlanRequest{
		Plan: planOf(t, s, plan), State: stateOf(t, s, orgState()),
	}, resp)
	requireNoDiags(t, resp.Diagnostics)
}

func TestOrgModifyPlanAllowsCreateDestroyAndRegionChange(t *testing.T) {
	_, c := newOrgFake(t, nil)
	r := NewAWSOrganizationResource()
	s := configured(t, r, c)
	mp := r.(resource.ResourceWithModifyPlan)
	run := func(plan, state tfsdk.Plan, st tfsdk.State) {
		resp := &resource.ModifyPlanResponse{Plan: plan}
		mp.ModifyPlan(context.Background(), resource.ModifyPlanRequest{Plan: plan, State: st}, resp)
		requireNoDiags(t, resp.Diagnostics)
	}
	// create: no state
	run(planOf(t, s, orgModel()), tfsdk.Plan{}, nullState(s))
	// region list change only
	plan := orgState()
	plan.RegionsToSkip = stringSet("ap-east-1")
	run(planOf(t, s, plan), tfsdk.Plan{}, stateOf(t, s, orgState()))
}

func TestOrgReadGoneRemovesState(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{"GET get": {trpcFail(404, "not found")}})
	r := NewAWSOrganizationResource()
	s := configured(t, r, c)

	state, diags := doRead(t, r, s, orgState())
	requireNoDiags(t, diags)

	if !state.Raw.IsNull() {
		t.Error("state still set after a 404")
	}
}

func TestOrgReadKeepsRemovingRecord(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{"GET get": {trpcOK(`{"_id":"o1","status":"CONNECTED","role_name":"StreamSecurity-AB12CD","removing_since":"2026-11-16T10:00:00Z"}`)}})
	r := NewAWSOrganizationResource()
	s := configured(t, r, c)

	state, diags := doRead(t, r, s, orgState())
	requireNoDiags(t, diags)

	var got AWSOrganizationResourceModel
	getState(t, state, &got)
	if got.ID.ValueString() != "o1" || got.Status.ValueString() != "CONNECTED" || got.CollectionToken.ValueString() != "tok+1" {
		t.Errorf("state = %+v", got)
	}
}

func TestOrgDeleteWaitsForRemoval(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{
		"POST delete": {trpcOK(`{"deleted":false}`)},
		"GET list":    {trpcOK(`[{"_id":"o1"}]`), trpcOK(`[{"_id":"o1"}]`), trpcOK(`[]`)},
	})
	r := NewAWSOrganizationResource()
	s := configured(t, r, c)

	requireNoDiags(t, doDelete(t, r, s, orgState()))

	if got := strings.Join(f.procedures(), ","); got != "POST delete,GET list,GET list,GET list" {
		t.Errorf("calls = %s", got)
	}
	if got := jsonOf(t, f.bodyOf("delete", 0)); got != `{"id":"o1","remove_accounts":true}` {
		t.Errorf("delete body = %s", got)
	}
}

func TestOrgDeleteTimeoutSaysRemovalContinues(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{
		"POST delete": {trpcOK(`{"deleted":false}`)},
		"GET list":    {trpcOK(`[{"_id":"o1"}]`)},
	})
	r := NewAWSOrganizationResource()
	s := configured(t, r, c)

	requireError(t, doDelete(t, r, s, orgState()), "removal continues in Stream")
}

func TestOrgImportIsRefused(t *testing.T) {
	_, c := newOrgFake(t, nil)
	r := NewAWSOrganizationResource()
	s := configured(t, r, c)
	resp := &resource.ImportStateResponse{State: nullState(s)}
	r.(resource.ResourceWithImportState).ImportState(context.Background(), resource.ImportStateRequest{ID: "o1"}, resp)
	requireError(t, resp.Diagnostics, "import")
}

func TestOrgDeleteRetriesTransientErrors(t *testing.T) {
	cases := []struct {
		name      string
		list      []fakeResponse
		wantErr   string
		wantCalls int
	}{
		{"transient then success", []fakeResponse{trpcFail(500, "boom"), trpcOK(`[]`)}, "", 2},
		{"three in a row", []fakeResponse{trpcFail(503, "unavailable")}, "503", 3},
		{"client error at once", []fakeResponse{trpcFail(403, "forbidden")}, "403", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, c := newOrgFake(t, map[string][]fakeResponse{
				"POST delete": {trpcOK(`{"deleted":false}`)},
				"GET list":    tc.list,
			})
			r := NewAWSOrganizationResource()
			s := configured(t, r, c)
			diags := doDelete(t, r, s, orgState())
			if tc.wantErr == "" {
				requireNoDiags(t, diags)
			} else {
				requireError(t, diags, "removal continues", tc.wantErr)
			}
			if n := len(f.procedures()) - 1; n != tc.wantCalls {
				t.Errorf("list calls = %d, want %d", n, tc.wantCalls)
			}
		})
	}
}

// If the cleanup fails too, the ID stays in state so the next apply deletes the organization.
func TestOrgCreateFailedCleanupKeepsTheID(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{
		"POST create": {trpcOK(createdRecord(""))},
		"POST delete": {trpcFail(500, "boom")},
	})
	r := NewAWSOrganizationResource()
	s := configured(t, r, c)
	state, diags := doCreate(t, r, s, orgModel())
	requireError(t, diags, "full access", "next apply")
	var got AWSOrganizationResourceModel
	getState(t, state, &got)
	if got.ID.ValueString() != "o1" {
		t.Errorf("id = %s, want o1 kept for the next apply", got.ID)
	}
}

func TestOrgReadRefreshesRegionsToSkip(t *testing.T) {
	cases := []struct {
		name, remote string
		state        types.Set
		want         []string // nil: the state value is kept
	}{
		{"changed in Stream", `,"regions_to_skip":["eu-west-1"]`, types.SetValueMust(types.StringType, []attr.Value{types.StringValue("us-east-2")}), []string{"eu-west-1"}},
		{"null and empty are the same", `,"regions_to_skip":[]`, types.SetNull(types.StringType), nil},
		{"same in another order", `,"regions_to_skip":["b","a"]`, types.SetValueMust(types.StringType, []attr.Value{types.StringValue("a"), types.StringValue("b")}), nil},
		{"not in the answer", ``, types.SetValueMust(types.StringType, []attr.Value{types.StringValue("a")}), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, c := newOrgFake(t, map[string][]fakeResponse{"GET get": {trpcOK(`{"_id":"o1","status":"CONNECTED"` + tc.remote + `}`)}})
			r := NewAWSOrganizationResource()
			s := configured(t, r, c)
			prior := orgState()
			prior.RegionsToSkip = tc.state

			state, diags := doRead(t, r, s, prior)
			requireNoDiags(t, diags)
			var got AWSOrganizationResourceModel
			getState(t, state, &got)
			if tc.want == nil {
				if !got.RegionsToSkip.Equal(tc.state) {
					t.Errorf("regions_to_skip = %s, want the state value %s", got.RegionsToSkip, tc.state)
				}
				return
			}
			if !sameStrings(setToStrings(context.Background(), got.RegionsToSkip, &diags), tc.want) {
				t.Errorf("regions_to_skip = %s, want %v", got.RegionsToSkip, tc.want)
			}
		})
	}
}
