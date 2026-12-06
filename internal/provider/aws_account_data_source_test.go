package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func readAWSAccount(t *testing.T, accounts string) (AWSAccountDataSourceModel, diag.Diagnostics) {
	t.Helper()
	ctx := context.Background()
	_, c := newFakeAPI(t, map[string]fakeResponse{"POST /graphql": accountsAnswer(accounts)})
	d := NewAWSAccountDataSource()
	configureResp := &datasource.ConfigureResponse{}
	d.(datasource.DataSourceWithConfigure).Configure(ctx, datasource.ConfigureRequest{ProviderData: c}, configureResp)
	requireNoDiags(t, configureResp.Diagnostics)
	schemaResp := &datasource.SchemaResponse{}
	d.Schema(ctx, datasource.SchemaRequest{}, schemaResp)
	s := schemaResp.Schema

	config := tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}
	requireNoDiags(t, config.Set(ctx, AWSAccountDataSourceModel{
		CloudAccountID:           types.StringValue("342709513957"),
		ID:                       types.StringNull(),
		DisplayName:              types.StringNull(),
		CloudRegions:             types.ListNull(types.StringType),
		TemplateURL:              types.StringNull(),
		ExternalID:               types.StringNull(),
		StreamSecCollectionToken: types.StringNull(),
		AccountAuthToken:         types.StringNull(),
	}))
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}}
	d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: s, Raw: config.Raw}}, resp)

	var got AWSAccountDataSourceModel
	if !resp.Diagnostics.HasError() {
		requireNoDiags(t, resp.State.Get(ctx, &got))
	}
	return got, resp.Diagnostics
}

func TestAWSAccountDataSourceOrgAccountWithNullFields(t *testing.T) {
	got, diags := readAWSAccount(t, `[
		{"_id":"other","cloud_account_id":"111122223333","status":"READY"},
		{"_id":"acc-1","cloud_account_id":"342709513957","display_name":"mgmt","status":"READY",
		 "cloud_regions":null,"template_url":null,"external_id":null,"lightlytics_collection_token":"tok","account_auth_token":null}]`)
	requireNoDiags(t, diags)
	if got.ID.ValueString() != "acc-1" || got.DisplayName.ValueString() != "mgmt" || got.StreamSecCollectionToken.ValueString() != "tok" {
		t.Errorf("got = %+v", got)
	}
	if !got.TemplateURL.IsNull() || !got.ExternalID.IsNull() || !got.AccountAuthToken.IsNull() || len(got.CloudRegions.Elements()) != 0 {
		t.Errorf("null fields = %+v", got)
	}
}

func TestAWSAccountDataSourceNotFound(t *testing.T) {
	_, diags := readAWSAccount(t, `[{"_id":"other","cloud_account_id":"111122223333","status":"READY"}]`)
	if !diags.HasError() || diags.Errors()[0].Summary() != "AWS account not found" ||
		!strings.Contains(diags.Errors()[0].Detail(), "342709513957") {
		t.Fatalf("diags = %v", diags)
	}
}
