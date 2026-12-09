package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"terraform-provider-streamsec/internal/client"
)

func readAWSAccount(t *testing.T, accounts string) (AWSAccountDataSourceModel, diag.Diagnostics) {
	t.Helper()
	_, c := newFakeAPI(t, map[string]fakeResponse{"POST /graphql": accountsAnswer(accounts)})
	return readAWSAccountWith(t, c, types.Int64Null())
}

func readAWSAccountWith(t *testing.T, c *client.Client, wait types.Int64) (AWSAccountDataSourceModel, diag.Diagnostics) {
	t.Helper()
	ctx := context.Background()
	d := NewAWSAccountDataSource()
	configureResp := &datasource.ConfigureResponse{}
	d.(datasource.DataSourceWithConfigure).Configure(ctx, datasource.ConfigureRequest{ProviderData: c}, configureResp)
	requireNoDiags(t, configureResp.Diagnostics)
	schemaResp := &datasource.SchemaResponse{}
	d.Schema(ctx, datasource.SchemaRequest{}, schemaResp)
	s := schemaResp.Schema

	config := tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}
	requireNoDiags(t, config.Set(ctx, AWSAccountDataSourceModel{
		CloudAccountID:           types.StringValue("123456789012"),
		ID:                       types.StringNull(),
		DisplayName:              types.StringNull(),
		CloudRegions:             types.ListNull(types.StringType),
		TemplateURL:              types.StringNull(),
		ExternalID:               types.StringNull(),
		StreamSecCollectionToken: types.StringNull(),
		AccountAuthToken:         types.StringNull(),
		WaitMinutes:              wait,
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
		{"_id":"acc-1","cloud_account_id":"123456789012","display_name":"mgmt","status":"READY",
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
		!strings.Contains(diags.Errors()[0].Detail(), "123456789012") {
		t.Fatalf("diags = %v", diags)
	}
}

func TestAWSAccountDataSourceWaitsForTheAccount(t *testing.T) {
	old := accountWaitInterval
	accountWaitInterval = time.Millisecond
	t.Cleanup(func() { accountWaitInterval = old })
	f, c := newOrgFake(t, map[string][]fakeResponse{"POST /graphql": {
		accountsAnswer(`[{"_id":"other","cloud_account_id":"111122223333","status":"READY"}]`),
		accountsAnswer(`[{"_id":"acc-1","cloud_account_id":"123456789012","status":"PENDING","lightlytics_collection_token":"tok"}]`),
	}})
	got, diags := readAWSAccountWith(t, c, types.Int64Value(1))
	requireNoDiags(t, diags)
	if got.ID.ValueString() != "acc-1" || len(f.procedures()) != 2 {
		t.Errorf("id = %s, calls = %v", got.ID, f.procedures())
	}
}

func TestAWSAccountDataSourceSlowLookupStopsAtTheDeadline(t *testing.T) {
	oldUnit := accountWaitUnit
	accountWaitUnit = 50 * time.Millisecond
	t.Cleanup(func() { accountWaitUnit = oldUnit })
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select { // slower than wait_minutes
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	c := &client.Client{Host: srv.Listener.Addr().String(), Token: testToken, Workspace: testWorkspace, HTTPClient: srv.Client()}

	start := time.Now()
	_, diags := readAWSAccountWith(t, c, types.Int64Value(1))
	if !diags.HasError() || diags.Errors()[0].Summary() != "AWS account not found" {
		t.Fatalf("diags = %v", diags)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("took %s, want about the 50ms deadline", took)
	}
}

// With wait_minutes, an account without its collection token yet (just added by an organization) is read again.
func TestAWSAccountDataSourceWaitsForTheCollectionToken(t *testing.T) {
	old := accountWaitInterval
	accountWaitInterval = time.Millisecond
	t.Cleanup(func() { accountWaitInterval = old })
	f, c := newOrgFake(t, map[string][]fakeResponse{"POST /graphql": {
		accountsAnswer(`[{"_id":"acc-1","cloud_account_id":"123456789012","status":"PENDING","lightlytics_collection_token":null}]`),
		accountsAnswer(`[{"_id":"acc-1","cloud_account_id":"123456789012","status":"READY","lightlytics_collection_token":"tok"}]`),
	}})
	got, diags := readAWSAccountWith(t, c, types.Int64Value(1))
	requireNoDiags(t, diags)
	if got.StreamSecCollectionToken.ValueString() != "tok" || len(f.procedures()) != 2 {
		t.Errorf("token = %s, calls = %v", got.StreamSecCollectionToken, f.procedures())
	}
}

// Without wait_minutes, an account without a token is returned at once (no change for existing users).
func TestAWSAccountDataSourceNoWaitReturnsAccountWithoutToken(t *testing.T) {
	got, diags := readAWSAccount(t, `[{"_id":"acc-1","cloud_account_id":"123456789012","status":"PENDING","lightlytics_collection_token":null}]`)
	requireNoDiags(t, diags)
	if got.ID.ValueString() != "acc-1" || !got.StreamSecCollectionToken.IsNull() {
		t.Errorf("got = %+v", got)
	}
}

// The wait ends with the account found but still without a token: the account is returned (the log source
// create then names the missing key).
func TestAWSAccountDataSourceWaitEndsWithoutToken(t *testing.T) {
	oldUnit, oldInterval := accountWaitUnit, accountWaitInterval
	accountWaitUnit, accountWaitInterval = 30*time.Millisecond, time.Millisecond
	t.Cleanup(func() { accountWaitUnit, accountWaitInterval = oldUnit, oldInterval })
	_, c := newOrgFake(t, map[string][]fakeResponse{"POST /graphql": {
		accountsAnswer(`[{"_id":"acc-1","cloud_account_id":"123456789012","status":"PENDING","lightlytics_collection_token":null}]`),
	}})
	got, diags := readAWSAccountWith(t, c, types.Int64Value(1))
	requireNoDiags(t, diags)
	if got.ID.ValueString() != "acc-1" {
		t.Errorf("got = %+v", got)
	}
}

// An account seen without its token and then removed during the wait is not found at the end.
func TestAWSAccountDataSourceAccountRemovedDuringWait(t *testing.T) {
	oldUnit, oldInterval := accountWaitUnit, accountWaitInterval
	accountWaitUnit, accountWaitInterval = 30*time.Millisecond, time.Millisecond
	t.Cleanup(func() { accountWaitUnit, accountWaitInterval = oldUnit, oldInterval })
	_, c := newOrgFake(t, map[string][]fakeResponse{"POST /graphql": {
		accountsAnswer(`[{"_id":"acc-1","cloud_account_id":"123456789012","status":"PENDING","lightlytics_collection_token":null}]`),
		accountsAnswer(`[]`),
	}})
	_, diags := readAWSAccountWith(t, c, types.Int64Value(1))
	if !diags.HasError() || diags.Errors()[0].Summary() != "AWS account not found" {
		t.Fatalf("diags = %v", diags)
	}
}
