package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// Stream Security answers null for ingest tokens and template URLs to credentials that may not read them.

// rawOf is an object of the schema's type, null but for attrs.
func rawOf(t *testing.T, typ tftypes.Type, attrs map[string]string) tftypes.Value {
	t.Helper()
	values := map[string]tftypes.Value{}
	for name, at := range typ.(tftypes.Object).AttributeTypes {
		values[name] = tftypes.NewValue(at, nil)
		if v, ok := attrs[name]; ok {
			values[name] = tftypes.NewValue(tftypes.String, v)
		}
	}
	return tftypes.NewValue(typ, values)
}

func stringAttr(t *testing.T, state tfsdk.State, name string) types.String {
	t.Helper()
	var v types.String
	requireNoDiags(t, state.GetAttribute(context.Background(), path.Root(name), &v))
	return v
}

func TestAckWithHiddenTokenFailsBeforeTheAck(t *testing.T) {
	cases := []struct {
		name    string
		new     func() resource.Resource
		idAttr  string
		account string
		field   string
	}{
		{"aws_account_ack", NewAWSAccountAckResource, "cloud_account_id", `{"_id":"acc-1","cloud_account_id":"123456789012"}`, "account_auth_token"},
		{"aws_cost_ack", NewAWSCostAckResource, "cloud_account_id", `{"_id":"acc-1","cloud_account_id":"123456789012"}`, "lightlytics_collection_token"},
		{"aws_real_time_events_ack", NewAWSRealTimeEventsAckResource, "cloud_account_id", `{"_id":"acc-1","cloud_account_id":"123456789012","realtime_regions":[]}`, "lightlytics_collection_token"},
		{"aws_response_ack", NewAWSResponseAckResource, "cloud_account_id", `{"_id":"acc-1","cloud_account_id":"123456789012"}`, "lightlytics_collection_token"},
		{"azure_tenant_ack", NewAzureTenantAckResource, "tenant_id", `{"_id":"acc-1","cloud_account_id":"123456789012"}`, "account_token"},
		{"gcp_project_ack", NewGCPProjectAckResource, "project_id", `{"_id":"acc-1","cloud_account_id":"123456789012"}`, "account_token"},
		{"gcp_response_ack", NewGCPResponseAckResource, "cloud_account_id", `{"_id":"acc-1","cloud_account_id":"123456789012"}`, "account_token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api, c := newFakeAPI(t, map[string]fakeResponse{"POST /graphql": accountsAnswer(`[` + tc.account + `]`)})
			r := tc.new()
			s := configured(t, r, c)
			plan := tfsdk.Plan{Schema: s, Raw: rawOf(t, s.Type().TerraformType(context.Background()), map[string]string{tc.idAttr: "123456789012"})}
			resp := &resource.CreateResponse{State: nullState(s)}
			r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: tfsdk.Config{Schema: s, Raw: plan.Raw}}, resp)

			requireError(t, resp.Diagnostics, tc.field, "123456789012", "full-access API token")
			api.expectCalls(apiCall{Method: "POST", URI: "/graphql", AnyBody: true}) // the account lookup, no ack
		})
	}
}

func TestAckUpdateWithHiddenTokenFailsBeforeTheAck(t *testing.T) {
	cases := []struct {
		name  string
		new   func() resource.Resource
		field string
	}{
		{"aws_account_ack", NewAWSAccountAckResource, "account_auth_token"},
		{"aws_response_ack", NewAWSResponseAckResource, "lightlytics_collection_token"},
		{"gcp_response_ack", NewGCPResponseAckResource, "account_token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api, c := newFakeAPI(t, map[string]fakeResponse{"POST /graphql": accountsAnswer(`[{"_id":"acc-1","cloud_account_id":"123456789012"}]`)})
			r := tc.new()
			s := configured(t, r, c)
			raw := rawOf(t, s.Type().TerraformType(context.Background()), map[string]string{"cloud_account_id": "123456789012", "id": "acc-1"})
			state := tfsdk.State{Schema: s, Raw: raw}
			plan := tfsdk.Plan{Schema: s, Raw: raw}
			resp := &resource.UpdateResponse{State: state}
			r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: state, Config: tfsdk.Config{Schema: s, Raw: raw}}, resp)

			requireError(t, resp.Diagnostics, tc.field, "123456789012", "full-access API token")
			api.expectCalls(apiCall{Method: "POST", URI: "/graphql", AnyBody: true}) // the account lookup, no ack
		})
	}
}

func TestRefreshWithHiddenTokenKeepsTheTokenInState(t *testing.T) {
	cases := []struct {
		name      string
		new       func() resource.Resource
		attrs     map[string]string
		account   string
		tokenAttr string
	}{
		{"aws_account", NewAWSAccountResource, map[string]string{"cloud_account_id": "123456789012"},
			`{"_id":"acc-1","cloud_account_id":"123456789012","status":"READY","display_name":"d","cloud_regions":[],"external_id":"e"}`, "account_auth_token"},
		{"aws_cost_ack", NewAWSCostAckResource, map[string]string{"cloud_account_id": "123456789012"},
			`{"_id":"acc-1","cloud_account_id":"123456789012"}`, "streamsec_collection_token"},
		{"aws_real_time_events_ack", NewAWSRealTimeEventsAckResource, map[string]string{"cloud_account_id": "123456789012", "region": "us-east-1"},
			`{"_id":"acc-1","cloud_account_id":"123456789012","realtime_regions":[{"region_name":"us-east-1","status":"READY"}]}`, "streamsec_collection_token"},
		{"aws_response_ack", NewAWSResponseAckResource, map[string]string{"cloud_account_id": "123456789012"},
			`{"_id":"acc-1","cloud_account_id":"123456789012","remediation":{"status":"READY","role_arn":"arn:aws:iam::123456789012:role/r","external_id":"e","runbook_list":[],"runbook_role_list":[],"policy_to_role_map":{}}}`, "streamsec_collection_token"},
		{"azure_tenant_ack", NewAzureTenantAckResource, map[string]string{"tenant_id": "123456789012"},
			`{"_id":"acc-1","cloud_account_id":"123456789012","subscriptions":[]}`, "account_token"},
		{"gcp_response_ack", NewGCPResponseAckResource, map[string]string{"cloud_account_id": "123456789012"},
			`{"_id":"acc-1","cloud_account_id":"123456789012","remediation":{"status":"READY","template_version":"1","location":"us-central1","runbook_list":[]}}`, "account_token"},
		{"azure_tenant", NewAzureTenantResource, map[string]string{"tenant_id": "123456789012"},
			`{"_id":"acc-1","cloud_account_id":"123456789012","status":"READY","display_name":"d"}`, "account_token"},
		{"gcp_project", NewGCPProjectResource, map[string]string{"project_id": "123456789012"},
			`{"_id":"acc-1","cloud_account_id":"123456789012","status":"READY","display_name":"d"}`, "account_token"},
		{"google_workspace", NewGoogleWorkspaceResource, map[string]string{"customer_id": "123456789012"},
			`{"_id":"acc-1","cloud_account_id":"123456789012","status":"READY","display_name":"d"}`, "account_token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, c := newFakeAPI(t, map[string]fakeResponse{"POST /graphql": accountsAnswer(`[` + tc.account + `]`)})
			r := tc.new()
			s := configured(t, r, c)
			attrs := map[string]string{"id": "acc-1", tc.tokenAttr: "kept-token"}
			for k, v := range tc.attrs {
				attrs[k] = v
			}
			state := tfsdk.State{Schema: s, Raw: rawOf(t, s.Type().TerraformType(context.Background()), attrs)}
			resp := &resource.ReadResponse{State: state}
			r.Read(context.Background(), resource.ReadRequest{State: state}, resp)

			requireNoDiags(t, resp.Diagnostics)
			if got := stringAttr(t, resp.State, tc.tokenAttr); got.ValueString() != "kept-token" {
				t.Errorf("%s = %s, want the one in state", tc.tokenAttr, got)
			}
		})
	}
}

// The account is created all the same, so it is saved (Terraform taints it) along with the error.
func TestCreateWithHiddenTokensSavesTheAccountAndFails(t *testing.T) {
	cases := []struct {
		name   string
		new    func() resource.Resource
		idAttr string
		answer string
		fields []string
	}{
		{"aws_account", NewAWSAccountResource, "cloud_account_id", `{"_id":"acc-1","template_url":null,"external_id":"e","lightlytics_collection_token":null,"account_auth_token":null}`,
			[]string{"template_url", "lightlytics_collection_token", "account_auth_token"}},
		{"azure_tenant", NewAzureTenantResource, "tenant_id", `{"_id":"acc-1","account_token":null}`, []string{"account_token"}},
		{"gcp_project", NewGCPProjectResource, "project_id", `{"_id":"acc-1","account_token":null}`, []string{"account_token"}},
		{"google_workspace", NewGoogleWorkspaceResource, "customer_id", `{"_id":"acc-1","account_token":null}`, []string{"account_token"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, c := newFakeAPI(t, map[string]fakeResponse{"POST /graphql": {200, `{"data":{"createAccount":` + tc.answer + `}}`}})
			r := tc.new()
			s := configured(t, r, c)
			planRaw := rawOf(t, s.Type().TerraformType(context.Background()), map[string]string{tc.idAttr: "123456789012"})
			if tc.name == "aws_account" { // cloud_regions is a list
				planRaw = withEmptyRegions(t, s, planRaw)
			}
			plan := tfsdk.Plan{Schema: s, Raw: planRaw}
			resp := &resource.CreateResponse{State: nullState(s)}
			r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: tfsdk.Config{Schema: s, Raw: plan.Raw}}, resp)

			requireError(t, resp.Diagnostics, append(tc.fields, "123456789012", "full-access API token")...)
			if text := diagsText(resp.Diagnostics.Warnings()); !strings.Contains(text, "tainted") {
				t.Errorf("warnings = %q, want the tainted-account note", text)
			}
			if got := stringAttr(t, resp.State, "id"); got.ValueString() != "acc-1" {
				t.Errorf("id in state = %s, want the created account", got)
			}
		})
	}
}

func withEmptyRegions(t *testing.T, s rschema.Schema, raw tftypes.Value) tftypes.Value {
	t.Helper()
	typ := s.Type().TerraformType(context.Background())
	values := map[string]tftypes.Value{}
	requireNoErr(t, raw.As(&values))
	values["cloud_regions"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{})
	return tftypes.NewValue(typ, values)
}

func requireNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestDataSourceWithHiddenTokenReturnsNull(t *testing.T) {
	cases := []struct {
		name   string
		new    func() datasource.DataSource
		idAttr string
	}{
		{"azure_tenant", NewAzureTenantDataSource, "tenant_id"},
		{"gcp_project", NewGCPProjectDataSource, "project_id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, c := newFakeAPI(t, map[string]fakeResponse{"POST /graphql": accountsAnswer(`[{"_id":"acc-1","cloud_account_id":"123456789012","status":"READY","display_name":"d"}]`)})
			ctx := context.Background()
			d := tc.new()
			configureResp := &datasource.ConfigureResponse{}
			d.(datasource.DataSourceWithConfigure).Configure(ctx, datasource.ConfigureRequest{ProviderData: c}, configureResp)
			requireNoDiags(t, configureResp.Diagnostics)
			schemaResp := &datasource.SchemaResponse{}
			d.Schema(ctx, datasource.SchemaRequest{}, schemaResp)
			s := schemaResp.Schema
			typ := s.Type().TerraformType(ctx)
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(typ, nil)}}
			d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: s, Raw: rawOf(t, typ, map[string]string{tc.idAttr: "123456789012"})}}, resp)

			requireNoDiags(t, resp.Diagnostics)
			if got := stringAttr(t, resp.State, "account_token"); !got.IsNull() {
				t.Errorf("account_token = %s, want null", got)
			}
		})
	}
}
