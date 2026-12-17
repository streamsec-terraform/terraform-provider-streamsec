package provider

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

const (
	connID              = "6750a1b2c3d4e5f6a7b8c9d0"
	connPath            = "/api/accounts/azure-tenants/" + connID
	connCollectorPath   = connPath + "/collector"
	connChangesPath     = connPath + "/changes"
	connTenant          = "a1b2c3d4-2222-3333-4444-555555555555"
	connOtherTenant     = "00000000-0000-0000-0000-0000000000a2"
	connAppID           = "aaaaaaaa-0000-0000-0000-000000000001"
	connToken           = "CONNTOK8"
	connCollectorToken  = "collector-token-value-9f8e7d"
	connSubscriptionOne = "00000000-0000-0000-0000-0000000000d1"
	connSubscriptionTwo = "00000000-0000-0000-0000-0000000000d2"
)

var connCreateCall = apiCall{Method: http.MethodPost, URI: "/api/accounts/azure-tenants/", Body: map[string]interface{}{
	"display_name": "Main tenant", "tenant": connTenant, "scope": "tenant", "install_method": "terraform",
}}

var deleteAccountCall = apiCall{Method: http.MethodPost, URI: "/graphql", Body: map[string]interface{}{
	"query": deleteAccountMutation, "variables": map[string]interface{}{"id": connID},
}}

func connectionJSON(scope, auth, step string, bound bool) string {
	if !bound {
		return fmt.Sprintf(`{"_id":%q,"display_name":"Main tenant","tenant_id":%q,"scope":%q,"short_id":"ab12","connection_token":%q,`+
			`"consent":{},"setup_step":%q,"bound":false,"auth":%q,"app_id":%q}`, connID, connTenant, scope, connToken, step, auth, connAppID)
	}
	return boundConnectionJSON(scope, auth, step, boundAccountFields{listed: tenantSubscriptionsJSON(true), unscanned: `[]`, autoOnboard: true})
}

type boundAccountFields struct {
	listed, unscanned, groups, extra string
	autoOnboard                      bool
}

func boundConnectionJSON(scope, auth, step string, fields boundAccountFields) string {
	groups := fields.groups
	if groups == "" {
		groups = map[string]string{"tenant": fmt.Sprintf(`[%q]`, connTenant), "management_groups": `["mg-prod","mg-dev"]`, azureScopeSubscriptions: `[]`}[scope]
	}
	extra := fields.extra
	if scope == azureScopeSubscriptions {
		extra += fmt.Sprintf(`,"subscription_ids":[%q,%q]`, connSubscriptionTwo, connSubscriptionOne)
	}
	if step == azureStepDone {
		extra += fmt.Sprintf(`,"unscanned_subscriptions":%s,"auto_onboard":%t`, fields.unscanned, fields.autoOnboard)
	}
	return fmt.Sprintf(`{"_id":%q,"display_name":"Main tenant","cloud_account_id":%q,"scope":%q,"short_id":"ab12","connection_token":%q,`+
		`"consent":{},"setup_step":%q,"bound":true,"auth":%q,"install":{"template_version":"1.0.0","management_groups":%s},`+
		`"tenant_subscriptions":%s%s}`, connID, connTenant, scope, connToken, step, auth, groups, fields.listed, extra)
}

func tenantSubscriptionsJSON(listed bool) string {
	if !listed {
		return `[]`
	}
	return fmt.Sprintf(`[{"id":%q,"name":"Production","state":"Enabled"},{"id":%q,"name":"Development","state":"Enabled"}]`,
		connSubscriptionOne, connSubscriptionTwo)
}

func importedAccountJSON(scope, auth string) string {
	extra := `,"access":{"realtime":"own","own_hub":{"namespace":"ns-events","name":"hub-events"},` +
		`"entra":{"categories":["AuditLogs","SignInLogs","RiskyUsers"],"from_own_hub":true,"on":true}}`
	if auth == azureAuthOwnApp {
		extra += fmt.Sprintf(`,"client_id":%q`, ackClientID)
	}
	return boundConnectionJSON(scope, auth, azureStepDone, boundAccountFields{
		listed: tenantSubscriptionsJSON(true), unscanned: fmt.Sprintf(`[%q]`, connSubscriptionTwo), extra: extra,
	})
}

func connectionTimeouts(remove string) timeouts.Value {
	attrTypes := map[string]attr.Type{"delete": types.StringType}
	if remove == "" {
		return timeouts.Value{Object: types.ObjectNull(attrTypes)}
	}
	return timeouts.Value{Object: types.ObjectValueMust(attrTypes, map[string]attr.Value{"delete": types.StringValue(remove)})}
}

func connectionPlan(collector bool) AzureConnectionResourceModel {
	return AzureConnectionResourceModel{
		ID:              types.StringUnknown(),
		DisplayName:     types.StringValue("Main tenant"),
		TenantID:        types.StringValue(connTenant),
		Scope:           types.StringValue("tenant"),
		SubscriptionIDs: types.SetNull(types.StringType),
		Realtime:        types.StringValue("stream"),
		Entra:           &azureEntraModel{Categories: []string{"AuditLogs", "SignInLogs"}, FromOwnHub: types.BoolNull()},
		Collector:       types.BoolValue(collector),
		ShortID:         types.StringUnknown(),
		AppID:           types.StringUnknown(),
		ConnectionToken: types.StringUnknown(),
		CollectorToken:  types.StringUnknown(),
		Bound:           types.BoolUnknown(),
		SetupStep:       types.StringUnknown(),
		Timeouts:        connectionTimeouts(""),
	}
}

func connectionState(bound bool, step string) AzureConnectionResourceModel {
	model := connectionPlan(false)
	model.ID = types.StringValue(connID)
	model.ShortID = types.StringValue("ab12")
	model.AppID = types.StringValue(connAppID)
	model.ConnectionToken = types.StringValue(connToken)
	model.CollectorToken = types.StringValue("")
	model.Bound = types.BoolValue(bound)
	model.SetupStep = types.StringValue(step)
	return model
}

func TestAzureConnectionCreateWithCollectorReadsTheEventsToken(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{
		"POST /api/accounts/azure-tenants/": {200, connectionJSON("tenant", azureAuthStreamApp, azureStepApprove, false)},
		"GET " + connCollectorPath:          {200, `{"token":"` + connCollectorToken + `"}`},
	})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	state, diags := doCreate(t, r, s, connectionPlan(true))
	requireNoDiags(t, diags)

	api.expectCalls(connCreateCall, apiCall{Method: http.MethodGet, URI: connCollectorPath})
	var got AzureConnectionResourceModel
	getState(t, state, &got)
	if got.ID.ValueString() != connID || got.ShortID.ValueString() != "ab12" || got.AppID.ValueString() != connAppID ||
		got.ConnectionToken.ValueString() != connToken || got.CollectorToken.ValueString() != connCollectorToken ||
		got.Bound.ValueBool() || got.SetupStep.ValueString() != azureStepApprove {
		t.Errorf("state = %+v", got)
	}
	if got.Realtime.ValueString() != "stream" || got.Entra == nil || len(got.Entra.Categories) != 2 {
		t.Errorf("the logs settings were not kept in state: %+v", got)
	}
}

func TestAzureConnectionCreateWithoutCollectorReadsNoToken(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{
		"POST /api/accounts/azure-tenants/": {200, connectionJSON("tenant", azureAuthStreamApp, azureStepApprove, false)},
	})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	state, diags := doCreate(t, r, s, connectionPlan(false))
	requireNoDiags(t, diags)

	api.expectCalls(connCreateCall)
	var got AzureConnectionResourceModel
	getState(t, state, &got)
	if got.CollectorToken.IsNull() || got.CollectorToken.ValueString() != "" {
		t.Errorf("collector_token = %s, want empty", got.CollectorToken)
	}
}

func TestAzureConnectionCreateSendsSortedSubscriptions(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{
		"POST /api/accounts/azure-tenants/": {200, connectionJSON(azureScopeSubscriptions, azureAuthStreamApp, azureStepApprove, false)},
	})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	plan := connectionPlan(false)
	plan.Scope = types.StringValue(azureScopeSubscriptions)
	plan.SubscriptionIDs = stringSet(connSubscriptionTwo, connSubscriptionOne)
	_, diags := doCreate(t, r, s, plan)
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPost, URI: "/api/accounts/azure-tenants/", Body: map[string]interface{}{
		"display_name": "Main tenant", "tenant": connTenant, "scope": azureScopeSubscriptions,
		"subscription_ids": []interface{}{connSubscriptionOne, connSubscriptionTwo}, "install_method": "terraform",
	}})
}

func TestAzureConnectionCreateErrorsShowStreamsReason(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   []string
	}{
		{409, `{"error":"Main tenant is already connected","details":{"reason":"already_connected","id":"` + connID + `"}}`,
			[]string{"409", "Main tenant is already connected", "(connection " + connID + ")", "remove that connection first"}},
		{409, `{"error":"This tenant is connected in another Stream workspace. Remove it there first."}`,
			[]string{"409", "connected in another Stream workspace"}},
		{403, `{"error":"Connecting a whole Azure tenant isn't turned on for this workspace."}`,
			[]string{"403", "isn't turned on for this workspace", "may be off for this workspace"}},
		{503, `{"error":"Stream couldn’t save the connection. Try again in a minute."}`,
			[]string{"503", "couldn’t save the connection", "apply again in a minute"}},
		{422, `{"detail":[{"loc":["body","scope"],"msg":"Input should be 'tenant'"}]}`,
			[]string{"422", "Input should be 'tenant'"}},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			api, c := newFakeAPI(t, map[string]fakeResponse{"POST /api/accounts/azure-tenants/": {tc.status, tc.body}})
			r := NewAzureConnectionResource()
			s := configured(t, r, c)

			state, diags := doCreate(t, r, s, connectionPlan(true))

			requireError(t, diags, tc.want...)
			api.expectCalls(connCreateCall)
			if !state.Raw.IsNull() {
				t.Errorf("a failed create left state %v", state.Raw)
			}
		})
	}
}

func TestAzureConnectionCollectorFailureKeepsTheConnectionForReplacement(t *testing.T) {
	_, c := newFakeAPI(t, map[string]fakeResponse{
		"POST /api/accounts/azure-tenants/": {200, connectionJSON("tenant", azureAuthStreamApp, azureStepApprove, false)},
		"GET " + connCollectorPath:          {503, `{"error":"try again"}`},
	})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	state, diags := doCreate(t, r, s, connectionPlan(true))

	requireError(t, diags, "events token", "503")
	var got AzureConnectionResourceModel
	getState(t, state, &got)
	if got.ID.ValueString() != connID {
		t.Errorf("state = %+v, want the created connection kept so Terraform replaces it", got)
	}
}

func TestAzureConnectionReadRefreshesAndKeepsWhatTheAnswerLeavesOut(t *testing.T) {
	bound := `{"_id":"` + connID + `","short_id":"ab12","connection_token":"` + connToken + `","scope":"tenant","setup_step":"done","bound":true}`
	api, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {200, bound}})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	state, diags := doRead(t, r, s, connectionState(false, azureStepInstall))
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodGet, URI: connPath})
	var got AzureConnectionResourceModel
	getState(t, state, &got)
	if !got.Bound.ValueBool() || got.SetupStep.ValueString() != "done" || got.AppID.ValueString() != connAppID ||
		got.DisplayName.ValueString() != "Main tenant" {
		t.Errorf("state = %+v", got)
	}
}

func TestAzureConnectionReadOfAGoneConnectionRemovesIt(t *testing.T) {
	_, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {404, `{"error":"No such Azure tenant connection."}`}})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	state, diags := doRead(t, r, s, connectionState(true, "done"))
	requireNoDiags(t, diags)

	if !state.Raw.IsNull() {
		t.Errorf("a gone connection stayed in state: %v", state.Raw)
	}
}

func TestAzureConnectionReadFailureIsAnError(t *testing.T) {
	_, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {500, `{"error":"boom"}`}})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	_, diags := doRead(t, r, s, connectionState(true, "done"))

	requireError(t, diags, "500", "boom")
}

func TestAzureConnectionReadRefreshesTheNameAndKeepsTheTenantAsConfigured(t *testing.T) {
	renamed := strings.Replace(importedAccountJSON("tenant", azureAuthStreamApp), `"Main tenant"`, `"Renamed in the console"`, 1)
	_, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {200, renamed}})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	prior := connectionState(true, "done")
	prior.TenantID = types.StringValue("contoso.example")
	state, diags := doRead(t, r, s, prior)
	requireNoDiags(t, diags)

	var got AzureConnectionResourceModel
	getState(t, state, &got)
	if got.DisplayName.ValueString() != "Renamed in the console" || got.TenantID.ValueString() != "contoso.example" {
		t.Errorf("display_name = %s, tenant_id = %s, want the new name and the configured tenant", got.DisplayName, got.TenantID)
	}
	if got.Realtime.ValueString() != "stream" || got.OwnHub != nil || got.Collector.ValueBool() {
		t.Errorf("state = %+v, want the configured logs kept", got)
	}
}

func importAndRead(t *testing.T, r resource.Resource, s rschema.Schema, id string) (tfsdk.State, diag.Diagnostics) {
	t.Helper()
	imported := &resource.ImportStateResponse{State: nullState(s)}
	r.(resource.ResourceWithImportState).ImportState(context.Background(), resource.ImportStateRequest{ID: id}, imported)
	requireNoDiags(t, imported.Diagnostics)
	resp := &resource.ReadResponse{State: imported.State}
	r.Read(context.Background(), resource.ReadRequest{State: imported.State}, resp)
	return resp.State, resp.Diagnostics
}

func TestAzureConnectionImport(t *testing.T) {
	t.Run("connected tenant", func(t *testing.T) {
		api, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {200, importedAccountJSON(azureScopeSubscriptions, azureAuthStreamApp)}})
		r := NewAzureConnectionResource()
		s := configured(t, r, c)

		state, diags := importAndRead(t, r, s, connID)
		requireNoDiags(t, diags)

		api.expectCalls(apiCall{Method: http.MethodGet, URI: connPath})
		var got AzureConnectionResourceModel
		getState(t, state, &got)
		if got.ID.ValueString() != connID || got.DisplayName.ValueString() != "Main tenant" || got.TenantID.ValueString() != connTenant ||
			got.Scope.ValueString() != azureScopeSubscriptions || !got.SubscriptionIDs.Equal(stringSet(connSubscriptionOne, connSubscriptionTwo)) ||
			got.Collector.ValueBool() || got.CollectorToken.ValueString() != "" || got.ConnectionToken.ValueString() != connToken ||
			!got.Bound.ValueBool() || got.SetupStep.ValueString() != "done" || !got.AppID.IsNull() {
			t.Errorf("state = %+v", got)
		}
		if got.Realtime.ValueString() != "own" || got.OwnHub == nil || *got.OwnHub != (azureOwnHub{Namespace: "ns-events", Name: "hub-events"}) ||
			got.Entra == nil || strings.Join(got.Entra.Categories, ",") != "AuditLogs,SignInLogs,RiskyUsers" || !got.Entra.FromOwnHub.ValueBool() {
			t.Errorf("logs = %s %+v %+v, want them read from the connection's access", got.Realtime, got.OwnHub, got.Entra)
		}

		plan := got
		plan.TenantID = types.StringValue(strings.ToUpper(connTenant))
		plan.AppID = types.StringUnknown()
		updated, diags := doUpdate(t, r, s, got, plan)
		requireNoDiags(t, diags)
		api.expectCalls(apiCall{Method: http.MethodGet, URI: connPath})
		var after AzureConnectionResourceModel
		getState(t, updated, &after)
		if !after.AppID.IsNull() || after.TenantID.ValueString() != strings.ToUpper(connTenant) {
			t.Errorf("after an update, app_id = %s and tenant_id = %s, want null and the configured case", after.AppID, after.TenantID)
		}
	})

	t.Run("connected tenant with a collector", func(t *testing.T) {
		extra := `,"app_id":"` + connAppID + `","access":{"realtime":"stream","own_hub":null,` +
			`"entra":{"categories":["AuditLogs","SignInLogs"],"from_own_hub":false,"on":true}},` +
			`"realtime":{"hub":{"namespace":"evhns-streamsec-ab12","collector":"func-streamsec-ab12"}}`
		account := boundConnectionJSON("tenant", azureAuthStreamApp, azureStepDone,
			boundAccountFields{listed: tenantSubscriptionsJSON(true), unscanned: `[]`, autoOnboard: true, extra: extra})
		api, c := newFakeAPI(t, map[string]fakeResponse{
			"GET " + connPath:          {200, account},
			"GET " + connCollectorPath: {200, `{"token":"` + connCollectorToken + `"}`},
		})
		r := NewAzureConnectionResource()
		s := configured(t, r, c)

		state, diags := importAndRead(t, r, s, connID)
		requireNoDiags(t, diags)

		api.expectCalls(apiCall{Method: http.MethodGet, URI: connPath}, apiCall{Method: http.MethodGet, URI: connCollectorPath})
		var got AzureConnectionResourceModel
		getState(t, state, &got)
		if !got.Collector.ValueBool() || got.CollectorToken.ValueString() != connCollectorToken || got.AppID.ValueString() != connAppID ||
			got.Entra == nil || got.Entra.FromOwnHub.IsNull() || got.Entra.FromOwnHub.ValueBool() {
			t.Errorf("state = %+v, entra = %+v, want the collector, its token, Stream's app and from_own_hub false", got, got.Entra)
		}
	})

	t.Run("unfinished connection", func(t *testing.T) {
		_, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {200, connectionJSON("tenant", azureAuthStreamApp, azureStepApprove, false)}})
		r := NewAzureConnectionResource()
		s := configured(t, r, c)

		state, diags := importAndRead(t, r, s, connID)
		requireNoDiags(t, diags)

		var got AzureConnectionResourceModel
		getState(t, state, &got)
		if got.TenantID.ValueString() != connTenant || got.Scope.ValueString() != "tenant" || !got.SubscriptionIDs.IsNull() ||
			got.Entra != nil || got.Bound.ValueBool() || got.AppID.ValueString() != connAppID {
			t.Errorf("state = %+v", got)
		}
	})
}

func TestAzureConnectionUpdateTurningTheCollectorOnReadsTheToken(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connCollectorPath: {200, `{"token":"` + connCollectorToken + `"}`}})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	plan := connectionState(true, "done")
	plan.Collector = types.BoolValue(true)
	plan.CollectorToken = types.StringUnknown()
	state, diags := doUpdate(t, r, s, connectionState(true, "done"), plan)
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodGet, URI: connCollectorPath})
	var got AzureConnectionResourceModel
	getState(t, state, &got)
	if got.CollectorToken.ValueString() != connCollectorToken {
		t.Errorf("collector_token = %s", got.CollectorToken)
	}
}

func TestAzureConnectionUpdateTurningTheCollectorOffClearsTheToken(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	prior := connectionState(true, "done")
	prior.Collector = types.BoolValue(true)
	prior.CollectorToken = types.StringValue(connCollectorToken)
	plan := connectionState(true, "done")
	plan.CollectorToken = types.StringValue("")
	state, diags := doUpdate(t, r, s, prior, plan)
	requireNoDiags(t, diags)

	api.expectCalls()
	var got AzureConnectionResourceModel
	getState(t, state, &got)
	if got.CollectorToken.ValueString() != "" {
		t.Errorf("collector_token kept after the collector turned off")
	}
}

func TestAzureConnectionUpdateSendsOnlyTheChangedLogsAfterTheBind(t *testing.T) {
	onOwnHub := func(m *AzureConnectionResourceModel) {
		m.Realtime = types.StringValue("own")
		m.OwnHub = &azureOwnHub{Namespace: "ns-events", Name: "hub-events"}
	}
	cases := []struct {
		name string
		from func(*AzureConnectionResourceModel)
		edit func(*AzureConnectionResourceModel)
		want map[string]interface{}
	}{
		{"realtime to own with its hub", nil, func(m *AzureConnectionResourceModel) {
			m.Realtime = types.StringValue("own")
			m.OwnHub = &azureOwnHub{Namespace: "ns-events", Name: "hub-events"}
		}, map[string]interface{}{"realtime": "own", "own_hub": map[string]interface{}{"namespace": "ns-events", "name": "hub-events"}}},
		{"own hub to another namespace", onOwnHub, func(m *AzureConnectionResourceModel) {
			m.OwnHub = &azureOwnHub{Namespace: "ns-other", Name: "hub-events"}
		}, map[string]interface{}{"own_hub": map[string]interface{}{"namespace": "ns-other", "name": "hub-events"}}},
		{"own hub to another hub", onOwnHub, func(m *AzureConnectionResourceModel) {
			m.OwnHub = &azureOwnHub{Namespace: "ns-events", Name: "hub-other"}
		}, map[string]interface{}{"own_hub": map[string]interface{}{"namespace": "ns-events", "name": "hub-other"}}},
		{"entra off", nil, func(m *AzureConnectionResourceModel) {
			m.Entra = nil
		}, map[string]interface{}{"entra": map[string]interface{}{"on": false, "categories": []interface{}{}, "from_own_hub": false}}},
		{"entra categories", nil, func(m *AzureConnectionResourceModel) {
			m.Entra = &azureEntraModel{Categories: []string{"AuditLogs"}, FromOwnHub: types.BoolValue(true)}
		}, map[string]interface{}{"entra": map[string]interface{}{"on": true, "categories": []interface{}{"AuditLogs"}, "from_own_hub": true}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + connChangesPath: {200, `{}`}})
			r := NewAzureConnectionResource()
			s := configured(t, r, c)

			prior := connectionState(true, "done")
			if tc.from != nil {
				tc.from(&prior)
			}
			plan := prior
			tc.edit(&plan)
			_, diags := doUpdate(t, r, s, prior, plan)
			requireNoDiags(t, diags)

			api.expectCalls(apiCall{Method: http.MethodPut, URI: connChangesPath, Body: tc.want})
		})
	}
}

func TestAzureConnectionUpdateSendsAClearedOwnHubAsNull(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + connChangesPath: {200, `{}`}})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	prior := connectionState(true, "done")
	prior.Realtime = types.StringValue("own")
	prior.OwnHub = &azureOwnHub{Namespace: "ns-events", Name: "hub-events"}
	_, diags := doUpdate(t, r, s, prior, connectionState(true, "done"))
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: connChangesPath, Body: map[string]interface{}{"realtime": "stream", "own_hub": nil}})
}

func TestAzureConnectionUpdateBeforeTheBindKeepsTheLogsInStateOnly(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {200, connectionJSON("tenant", azureAuthStreamApp, azureStepAccess, false)}})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	plan := connectionState(false, azureStepAccess)
	plan.Realtime = types.StringValue("off")
	plan.Entra = nil
	state, diags := doUpdate(t, r, s, connectionState(false, azureStepAccess), plan)
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodGet, URI: connPath})
	var got AzureConnectionResourceModel
	getState(t, state, &got)
	if got.Realtime.ValueString() != "off" || got.Entra != nil {
		t.Errorf("state = %+v, want the new logs settings", got)
	}
}

func TestAzureConnectionUpdateSendsTheLogsOfATenantBoundSinceThePlan(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{
		"GET " + connPath:        {200, connectionJSON("tenant", azureAuthStreamApp, "done", true)},
		"PUT " + connChangesPath: {200, `{}`},
	})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	plan := connectionState(false, azureStepInstall)
	plan.Realtime = types.StringValue("off")
	_, diags := doUpdate(t, r, s, connectionState(false, azureStepInstall), plan)
	requireNoDiags(t, diags)

	api.expectCalls(
		apiCall{Method: http.MethodGet, URI: connPath},
		apiCall{Method: http.MethodPut, URI: connChangesPath, Body: map[string]interface{}{"realtime": "off"}},
	)
}

func TestAzureConnectionUpdateOfLogsWhenTheConnectionCantBeRead(t *testing.T) {
	cases := []struct {
		name      string
		answer    fakeResponse
		wantError string
	}{
		{"gone", fakeResponse{404, `{"error":"No such Azure tenant connection."}`}, ""},
		{"read failure", fakeResponse{500, `{"error":"boom"}`}, "Unable to read the Azure connection"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: tc.answer})
			r := NewAzureConnectionResource()
			s := configured(t, r, c)

			plan := connectionState(false, azureStepInstall)
			plan.Realtime = types.StringValue("off")
			_, diags := doUpdate(t, r, s, connectionState(false, azureStepInstall), plan)

			if tc.wantError == "" {
				requireNoDiags(t, diags)
			} else {
				requireError(t, diags, tc.wantError, "boom")
			}
			api.expectCalls(apiCall{Method: http.MethodGet, URI: connPath})
		})
	}
}

func TestAzureConnectionUpdateRenamesABoundTenantInPlace(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + connPath + "/name": {200, `{"display_name":"Renamed tenant"}`}})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	plan := connectionState(true, "done")
	plan.DisplayName = types.StringValue("Renamed tenant")
	state, diags := doUpdate(t, r, s, connectionState(true, "done"), plan)
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: connPath + "/name", Body: map[string]interface{}{"display_name": "Renamed tenant"}})
	var got AzureConnectionResourceModel
	getState(t, state, &got)
	if got.DisplayName.ValueString() != "Renamed tenant" || got.ID.ValueString() != connID {
		t.Errorf("state = %+v, want the same connection renamed", got)
	}
}

func TestAzureConnectionUpdateRefusesSubscriptionsKnownOnlyAtApplyAfterTheBind(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	prior, plan := connectionState(true, "done"), connectionState(true, "done")
	prior.Scope, plan.Scope = types.StringValue(azureScopeSubscriptions), types.StringValue(azureScopeSubscriptions)
	prior.SubscriptionIDs = stringSet(connSubscriptionOne)
	plan.SubscriptionIDs = stringSet(connSubscriptionOne, connSubscriptionTwo)
	plan.DisplayName = types.StringValue("Renamed tenant")
	_, diags := doUpdate(t, r, s, prior, plan)

	requireError(t, diags, "subscription_ids can't change after the connection is bound", "create a new connection")
	api.expectCalls()
}

func TestAzureConnectionUpdateKeepsTheNameWhenStreamRefusesTheRename(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{
		"PUT " + connPath + "/name": {409, `{"error":"This tenant is being removed."}`},
	})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	plan := connectionState(true, "done")
	plan.DisplayName = types.StringValue("Renamed tenant")
	plan.Realtime = types.StringValue("off")
	state, diags := doUpdate(t, r, s, connectionState(true, "done"), plan)

	requireError(t, diags, "Unable to rename the Azure tenant", "This tenant is being removed.")
	api.expectCalls(apiCall{Method: http.MethodPut, URI: connPath + "/name", Body: map[string]interface{}{"display_name": "Renamed tenant"}})
	var got AzureConnectionResourceModel
	getState(t, state, &got)
	if got.DisplayName.ValueString() != "Main tenant" || got.Realtime.ValueString() != "stream" {
		t.Errorf("state = %+v, want the prior state", got)
	}
}

func TestAzureConnectionUpdateSendsWhatThePlanFoundTheTenantConnectedFor(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + connChangesPath: {200, `{}`}})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	plan := connectionState(true, "done")
	plan.Realtime = types.StringValue("off")
	_, diags := doUpdate(t, r, s, connectionState(false, azureStepInstall), plan)
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: connChangesPath, Body: map[string]interface{}{"realtime": "off"}})
}

func TestAzureConnectionUpdateSendsNothingForAnEquivalentEntraList(t *testing.T) {
	for _, categories := range [][]string{
		{"UserRiskEvents", "RiskyUsers"},
		{"SignInLogs", "RiskyUsers", "AuditLogs", "UserRiskEvents", "RiskyUsers"},
	} {
		t.Run(strings.Join(categories, ","), func(t *testing.T) {
			api, c := newFakeAPI(t, map[string]fakeResponse{})
			r := NewAzureConnectionResource()
			s := configured(t, r, c)

			prior, plan := connectionState(true, "done"), connectionState(true, "done")
			prior.Entra = &azureEntraModel{
				Categories: []string{"AuditLogs", "SignInLogs", "RiskyUsers", "UserRiskEvents"}, FromOwnHub: types.BoolNull(),
			}
			plan.Entra = &azureEntraModel{Categories: categories, FromOwnHub: types.BoolValue(false)}
			_, diags := doUpdate(t, r, s, prior, plan)
			requireNoDiags(t, diags)

			api.expectCalls()
		})
	}
}

func TestAzureConnectionUpdateChangeFailureIsAnError(t *testing.T) {
	_, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + connChangesPath: {409, `{"error":"This connection isn’t installed yet."}`}})
	r := NewAzureConnectionResource()
	s := configured(t, r, c)

	plan := connectionState(true, "done")
	plan.Realtime = types.StringValue("off")
	_, diags := doUpdate(t, r, s, connectionState(true, "done"), plan)

	requireError(t, diags, "409", "isn’t installed yet")
}

func TestAzureConnectionDelete(t *testing.T) {
	get := apiCall{Method: http.MethodGet, URI: connPath}
	discard := apiCall{Method: http.MethodDelete, URI: connPath}
	gone := fakeResponse{404, `{"error":"No such Azure tenant connection."}`}
	bound := fakeResponse{200, connectionJSON("tenant", azureAuthStreamApp, "done", true)}
	cases := []struct {
		name   string
		gets   []fakeResponse
		routes map[string]fakeResponse
		want   []apiCall
	}{
		{"unfinished connection is discarded", []fakeResponse{{200, connectionJSON("tenant", azureAuthStreamApp, azureStepInstall, false)}},
			map[string]fakeResponse{"DELETE " + connPath: {200, `{"_id":"` + connID + `"}`}},
			[]apiCall{get, discard}},
		{"bound connection is removed like a v1 tenant, then awaited", []fakeResponse{bound, bound, gone},
			map[string]fakeResponse{"POST /graphql": {200, `{"data":{"deleteAccount":null}}`}},
			[]apiCall{get, deleteAccountCall, get, get}},
		{"tenant already being removed", []fakeResponse{bound, gone},
			map[string]fakeResponse{"POST /graphql": {200, `{"errors":[{"message":"Account already in deleting procedure - please wait"}]}`}},
			[]apiCall{get, deleteAccountCall, get}},
		{"gone connection", []fakeResponse{gone}, nil, []apiCall{get}},
		{"connection gone while discarding", []fakeResponse{{200, connectionJSON("tenant", azureAuthStreamApp, azureStepApprove, false)}},
			map[string]fakeResponse{"DELETE " + connPath: gone},
			[]apiCall{get, discard}},
		{"connection gone after the discard was refused", []fakeResponse{{200, connectionJSON("tenant", azureAuthStreamApp, azureStepInstall, false)}, gone},
			map[string]fakeResponse{"DELETE " + connPath: {409, `{"error":"Stream is syncing this tenant."}`}},
			[]apiCall{get, discard, get}},
		{"connection bound while discarding", []fakeResponse{{200, connectionJSON("tenant", azureAuthStreamApp, azureStepInstall, false)}, bound, gone},
			map[string]fakeResponse{
				"DELETE " + connPath: {409, `{"error":"A connected tenant is removed from the Azure page."}`},
				"POST /graphql":      {200, `{"data":{"deleteAccount":null}}`},
			},
			[]apiCall{get, discard, get, deleteAccountCall, get}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fastPolls(t)
			api, c := newFakeAPI(t, tc.routes)
			api.queue("GET "+connPath, tc.gets...)
			r := NewAzureConnectionResource()
			s := configured(t, r, c)

			requireNoDiags(t, doDelete(t, r, s, connectionState(false, azureStepApprove)))

			api.expectCalls(tc.want...)
		})
	}
}

func TestAzureConnectionDeleteFailures(t *testing.T) {
	pending := fakeResponse{200, connectionJSON("tenant", azureAuthStreamApp, azureStepApprove, false)}
	bound := fakeResponse{200, connectionJSON("tenant", azureAuthStreamApp, "done", true)}
	cases := []struct {
		name   string
		get    fakeResponse
		routes map[string]fakeResponse
		want   []string
	}{
		{"discard refused", pending, map[string]fakeResponse{"DELETE " + connPath: {500, `{"error":"boom"}`}},
			[]string{"discard", "500", "boom"}},
		{"discard refused while still unfinished", pending,
			map[string]fakeResponse{"DELETE " + connPath: {409, `{"error":"This connection moved on."}`}},
			[]string{"discard", "409", "moved on"}},
		{"remove refused", bound, map[string]fakeResponse{"POST /graphql": {200, `{"errors":[{"message":"Account: ` + connID + ` not found"}]}`}},
			[]string{"Unable to remove the Azure tenant", connID, "not found"}},
		{"removal never finishes", bound, map[string]fakeResponse{"POST /graphql": {200, `{"data":{"deleteAccount":null}}`}},
			[]string{"Unable to remove the Azure tenant", "timed out", "finish removing the tenant"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fastPolls(t)
			tc.routes["GET "+connPath] = tc.get
			_, c := newFakeAPI(t, tc.routes)
			r := NewAzureConnectionResource()
			s := configured(t, r, c)

			prior := connectionState(false, azureStepApprove)
			prior.Timeouts = connectionTimeouts("300ms")
			requireError(t, doDelete(t, r, s, prior), tc.want...)
		})
	}
}

func modifyConnectionPlan(t *testing.T, r resource.Resource, s rschema.Schema, prior, plan AzureConnectionResourceModel) *resource.ModifyPlanResponse {
	t.Helper()
	p := planOf(t, s, plan)
	resp := &resource.ModifyPlanResponse{Plan: p}
	r.(resource.ResourceWithModifyPlan).ModifyPlan(context.Background(), resource.ModifyPlanRequest{
		Plan: p, State: stateOf(t, s, prior), Config: tfsdk.Config{Schema: s, Raw: p.Raw},
	}, resp)
	return resp
}

func TestAzureConnectionPlanReadsAStaleBound(t *testing.T) {
	renamed := func(m *AzureConnectionResourceModel) { m.DisplayName = types.StringValue("Other") }
	subscriptions := func(ids ...string) func(*AzureConnectionResourceModel) {
		return func(m *AzureConnectionResourceModel) {
			m.Scope = types.StringValue(azureScopeSubscriptions)
			m.SubscriptionIDs = stringSet(ids...)
		}
	}
	cases := []struct {
		name        string
		live        *fakeResponse
		prior, edit func(*AzureConnectionResourceModel)
		wantReplace string
		wantBound   bool
		wantError   []string
	}{
		{"renamed and bound meanwhile", &fakeResponse{200, connectionJSON("tenant", azureAuthStreamApp, "done", true)}, nil, renamed,
			"", true, nil},
		{"renamed and still unfinished", &fakeResponse{200, connectionJSON("tenant", azureAuthStreamApp, azureStepInstall, false)}, nil, renamed,
			"display_name", false, nil},
		{"renamed and gone", &fakeResponse{404, `{"error":"No such Azure tenant connection."}`}, nil, renamed, "display_name", false, nil},
		{"logs and bound meanwhile", &fakeResponse{200, connectionJSON("tenant", azureAuthStreamApp, "done", true)}, nil,
			func(m *AzureConnectionResourceModel) { m.Realtime = types.StringValue("off") }, "", true, nil},
		{"renamed, tenant id in another case and bound meanwhile", &fakeResponse{200, connectionJSON("tenant", azureAuthStreamApp, "done", true)},
			nil, func(m *AzureConnectionResourceModel) {
				m.DisplayName = types.StringValue("Other")
				m.TenantID = types.StringValue(strings.ToUpper(connTenant))
			}, "", true, nil},
		{"tenant id in another case and bound meanwhile", &fakeResponse{200, connectionJSON("tenant", azureAuthStreamApp, "done", true)},
			nil, func(m *AzureConnectionResourceModel) {
				m.Realtime = types.StringValue("off")
				m.TenantID = types.StringValue(strings.ToUpper(connTenant))
			}, "", true, nil},
		{"subscriptions and bound meanwhile", &fakeResponse{200, connectionJSON(azureScopeSubscriptions, azureAuthStreamApp, "done", true)},
			subscriptions(connSubscriptionOne), subscriptions(connSubscriptionOne, connSubscriptionTwo), "", true,
			[]string{"subscription_ids can't change after the connection is bound"}},
		{"read failure", &fakeResponse{500, `{"error":"boom"}`}, nil, renamed, "", false, []string{"Unable to read the Azure connection", "500"}},
		{"replaced anyway", nil, nil, func(m *AzureConnectionResourceModel) {
			m.DisplayName = types.StringValue("Other")
			m.TenantID = types.StringValue(connOtherTenant)
		}, "display_name", false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			routes := map[string]fakeResponse{}
			var want []apiCall
			if tc.live != nil {
				routes["GET "+connPath] = *tc.live
				want = []apiCall{{Method: http.MethodGet, URI: connPath}}
			}
			api, c := newFakeAPI(t, routes)
			r := NewAzureConnectionResource()
			s := configured(t, r, c)

			prior := connectionState(false, azureStepInstall)
			if tc.prior != nil {
				tc.prior(&prior)
			}
			plan := prior
			tc.edit(&plan)
			resp := modifyConnectionPlan(t, r, s, prior, plan)

			api.expectCalls(want...)
			if tc.wantError != nil {
				requireError(t, resp.Diagnostics, tc.wantError...)
				return
			}
			requireNoDiags(t, resp.Diagnostics)
			var replaced []string
			for _, p := range resp.RequiresReplace {
				replaced = append(replaced, p.String())
			}
			if strings.Join(replaced, ",") != tc.wantReplace {
				t.Errorf("RequiresReplace = %v, want %q", replaced, tc.wantReplace)
			}
			var got AzureConnectionResourceModel
			requireNoDiags(t, resp.Plan.Get(context.Background(), &got))
			if got.Bound.ValueBool() != tc.wantBound || (tc.wantBound && got.SetupStep.ValueString() != "done") {
				t.Errorf("planned bound = %s, setup_step = %s", got.Bound, got.SetupStep)
			}
		})
	}
}

func connectionAttrs(t *testing.T, schema *tfprotov6.Schema, overrides map[string]tftypes.Value) map[string]tftypes.Value {
	t.Helper()
	attrs := map[string]tftypes.Value{}
	for name, typ := range schema.ValueType().(tftypes.Object).AttributeTypes {
		attrs[name] = tftypes.NewValue(typ, nil)
	}
	attrs["display_name"] = str("Main tenant")
	attrs["tenant_id"] = str(connTenant)
	attrs["scope"] = str("tenant")
	attrs["realtime"] = str("stream")
	attrs["collector"] = tftypes.NewValue(tftypes.Bool, false)
	for name, value := range overrides {
		attrs[name] = value
	}
	return attrs
}

func boundConnectionAttrs(t *testing.T, schema *tfprotov6.Schema, bound bool, overrides map[string]tftypes.Value) map[string]tftypes.Value {
	t.Helper()
	attrs := connectionAttrs(t, schema, map[string]tftypes.Value{
		"id": str(connID), "short_id": str("ab12"), "app_id": str(connAppID), "connection_token": str(connToken),
		"collector_token": str(""), "bound": tftypes.NewValue(tftypes.Bool, bound), "setup_step": str("done"),
	})
	for name, value := range overrides {
		attrs[name] = value
	}
	return attrs
}

func ownHubValue(schema *tfprotov6.Schema, namespace, name string) tftypes.Value {
	typ := schema.ValueType().(tftypes.Object).AttributeTypes["own_hub"]
	return tftypes.NewValue(typ, map[string]tftypes.Value{"namespace": str(namespace), "name": str(name)})
}

func planChange(t *testing.T, server tfprotov6.ProviderServer, typeName string, schema *tfprotov6.Schema, prior, next map[string]tftypes.Value) *tfprotov6.PlanResourceChangeResponse {
	t.Helper()
	proposed := objectValue(t, schema, next)
	out, err := server.PlanResourceChange(context.Background(), &tfprotov6.PlanResourceChangeRequest{
		TypeName:         typeName,
		PriorState:       objectValue(t, schema, prior),
		ProposedNewState: proposed,
		Config:           proposed,
	})
	if err != nil {
		t.Fatalf("PlanResourceChange: %s", err)
	}
	return out
}

func plannedAttrs(t *testing.T, schema *tfprotov6.Schema, out *tfprotov6.PlanResourceChangeResponse) map[string]tftypes.Value {
	t.Helper()
	planned, err := out.PlannedState.Unmarshal(schema.ValueType())
	if err != nil {
		t.Fatalf("Unmarshal: %s", err)
	}
	var attrs map[string]tftypes.Value
	if err := planned.As(&attrs); err != nil {
		t.Fatalf("As: %s", err)
	}
	return attrs
}

func TestAzureConnectionPlan(t *testing.T) {
	server, resp := protocolServer(t)
	schema := resp.ResourceSchemas["streamsec_azure_connection"]
	subscriptions := func(ids ...string) map[string]tftypes.Value {
		return map[string]tftypes.Value{"scope": str(azureScopeSubscriptions), "subscription_ids": strSet(ids...)}
	}

	cases := []struct {
		name        string
		bound       bool
		prior, next map[string]tftypes.Value
		wantReplace []string
		wantError   string
	}{
		{"display name before the bind", false, nil, map[string]tftypes.Value{"display_name": str("Other")}, []string{"display_name"}, ""},
		{"display name after the bind", true, nil, map[string]tftypes.Value{"display_name": str("Other")}, nil, ""},
		{"display name not known yet after the bind", true, nil,
			map[string]tftypes.Value{"display_name": tftypes.NewValue(tftypes.String, tftypes.UnknownValue)}, nil, ""},
		{"tenant", false, nil, map[string]tftypes.Value{"tenant_id": str(connOtherTenant)}, []string{"tenant_id"}, ""},
		{"tenant after the bind", true, nil, map[string]tftypes.Value{"tenant_id": str(connOtherTenant)}, []string{"tenant_id"}, ""},
		{"a domain to another domain", true, map[string]tftypes.Value{"tenant_id": str("contoso.example")},
			map[string]tftypes.Value{"tenant_id": str("fabrikam.example")}, []string{"tenant_id"}, ""},
		{"tenant not known yet", true, nil,
			map[string]tftypes.Value{"tenant_id": tftypes.NewValue(tftypes.String, tftypes.UnknownValue)}, []string{"tenant_id"}, ""},
		{"tenant id imported in lowercase, configured in uppercase", true, nil,
			map[string]tftypes.Value{"tenant_id": str(strings.ToUpper(connTenant))}, nil, ""},
		{"scope", false, nil, map[string]tftypes.Value{"scope": str("management_groups")}, []string{"scope"}, ""},
		{"subscriptions before the bind", false, subscriptions(connSubscriptionOne), subscriptions(connSubscriptionTwo),
			[]string{"subscription_ids"}, ""},
		{"subscriptions after the bind", true, subscriptions(connSubscriptionOne), subscriptions(connSubscriptionOne, connSubscriptionTwo),
			nil, "adds subscriptions with their install"},
		{"subscriptions and a rename after the bind", true, subscriptions(connSubscriptionOne), map[string]tftypes.Value{
			"display_name": str("Other"), "subscription_ids": strSet(connSubscriptionOne, connSubscriptionTwo)},
			nil, "adds subscriptions with their install"},
		{"subscriptions not known yet after the bind", true, subscriptions(connSubscriptionOne),
			map[string]tftypes.Value{"subscription_ids": tftypes.NewValue(stringSetType, tftypes.UnknownValue)}, nil, ""},
		{"a subscription not known yet after the bind", true, subscriptions(connSubscriptionOne), map[string]tftypes.Value{
			"subscription_ids": tftypes.NewValue(stringSetType, []tftypes.Value{str(connSubscriptionOne), tftypes.NewValue(tftypes.String, tftypes.UnknownValue)})},
			nil, ""},
		{"subscriptions not known yet before the bind", false, subscriptions(connSubscriptionOne),
			map[string]tftypes.Value{"subscription_ids": tftypes.NewValue(stringSetType, tftypes.UnknownValue)}, []string{"subscription_ids"}, ""},
		{"scope after the bind replaces it", true, subscriptions(connSubscriptionOne),
			map[string]tftypes.Value{"scope": str("tenant"), "subscription_ids": nullStrSet}, []string{"scope", "subscription_ids"}, ""},
		{"logs after the bind", true, nil, map[string]tftypes.Value{"realtime": str("own"), "own_hub": ownHubValue(schema, "ns", "hub")}, nil, ""},
		{"collector", true, nil, map[string]tftypes.Value{"collector": tftypes.NewValue(tftypes.Bool, true)}, nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prior := boundConnectionAttrs(t, schema, tc.bound, tc.prior)
			next := boundConnectionAttrs(t, schema, tc.bound, tc.prior)
			for name, value := range tc.next {
				next[name] = value
			}
			out := planChange(t, server, "streamsec_azure_connection", schema, prior, next)

			errs := protocolErrors(out.Diagnostics)
			if tc.wantError != "" {
				if !strings.Contains(errs, tc.wantError) || !strings.Contains(errs, "create a new connection") {
					t.Fatalf("errors = %q, want %q", errs, tc.wantError)
				}
				return
			}
			requireNoProtocolErrors(t, out.Diagnostics)
			requireReplaced(t, out, tc.wantReplace...)
		})
	}
}

func TestAzureConnectionPlanOfATenantGUIDAsADomain(t *testing.T) {
	server, resp := protocolServer(t)
	schema := resp.ResourceSchemas["streamsec_azure_connection"]
	for name, bound := range map[string]bool{"unfinished": false, "connected": true} {
		t.Run(name, func(t *testing.T) {
			out := planChange(t, server, "streamsec_azure_connection", schema, boundConnectionAttrs(t, schema, bound, nil),
				boundConnectionAttrs(t, schema, bound, map[string]tftypes.Value{"tenant_id": str("contoso.example")}))

			requireProtocolErrorOn(t, out.Diagnostics, "tenant_id")
			if errs := protocolErrors(out.Diagnostics); !strings.Contains(errs, fmt.Sprintf("set tenant_id to %q", connTenant)) {
				t.Errorf("errors = %q, want the GUID to set", errs)
			}
			requireReplaced(t, out)
		})
	}
}

func TestAzureConnectionPlanOfATenantDomainAsAGUID(t *testing.T) {
	server, resp := protocolServer(t)
	schema := resp.ResourceSchemas["streamsec_azure_connection"]
	cases := []struct {
		name, tenant string
		live         fakeResponse
		wantReplace  string
		wantError    []string
	}{
		{"the connected tenant", strings.ToUpper(connTenant), fakeResponse{200, connectionJSON("tenant", azureAuthStreamApp, "done", true)}, "", nil},
		{"the unfinished connection's tenant", connTenant, fakeResponse{200, connectionJSON("tenant", azureAuthStreamApp, azureStepApprove, false)}, "", nil},
		{"another tenant", connOtherTenant, fakeResponse{200, connectionJSON("tenant", azureAuthStreamApp, "done", true)}, "tenant_id", nil},
		{"gone", connTenant, fakeResponse{404, `{"error":"No such Azure tenant connection."}`}, "tenant_id", nil},
		{"read failure", connTenant, fakeResponse{500, `{"error":"boom"}`}, "", []string{"Unable to read the Azure connection", "500"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			domain := map[string]tftypes.Value{"tenant_id": str("contoso.example")}
			out := planChange(t, server, "streamsec_azure_connection", schema, boundConnectionAttrs(t, schema, true, domain),
				boundConnectionAttrs(t, schema, true, map[string]tftypes.Value{"tenant_id": str(tc.tenant)}))
			requireNoProtocolErrors(t, out.Diagnostics)
			requireReplaced(t, out)

			api, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: tc.live})
			r := NewAzureConnectionResource()
			s := configured(t, r, c)
			prior := connectionState(true, "done")
			prior.TenantID = types.StringValue("contoso.example")
			plan := prior
			plan.TenantID = types.StringValue(tc.tenant)
			modified := modifyConnectionPlan(t, r, s, prior, plan)

			api.expectCalls(apiCall{Method: http.MethodGet, URI: connPath})
			if tc.wantError != nil {
				requireError(t, modified.Diagnostics, tc.wantError...)
				return
			}
			requireNoDiags(t, modified.Diagnostics)
			var replaced []string
			for _, p := range modified.RequiresReplace {
				replaced = append(replaced, p.String())
			}
			if strings.Join(replaced, ",") != tc.wantReplace {
				t.Errorf("RequiresReplace = %v, want %q", replaced, tc.wantReplace)
			}
		})
	}
}

func TestAzureConnectionPlanOfTheCollectorToken(t *testing.T) {
	server, resp := protocolServer(t)
	schema := resp.ResourceSchemas["streamsec_azure_connection"]
	on := tftypes.NewValue(tftypes.Bool, true)
	off := tftypes.NewValue(tftypes.Bool, false)

	cases := []struct {
		name      string
		prior     tftypes.Value
		next      tftypes.Value
		token     tftypes.Value
		wantToken tftypes.Value
	}{
		{"turned on", off, on, str(""), tftypes.NewValue(tftypes.String, tftypes.UnknownValue)},
		{"turned off", on, off, str(connCollectorToken), str("")},
		{"kept on", on, on, str(connCollectorToken), str(connCollectorToken)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prior := boundConnectionAttrs(t, schema, true, map[string]tftypes.Value{"collector": tc.prior, "collector_token": tc.token})
			next := boundConnectionAttrs(t, schema, true, map[string]tftypes.Value{"collector": tc.next, "collector_token": tc.token})
			out := planChange(t, server, "streamsec_azure_connection", schema, prior, next)
			requireNoProtocolErrors(t, out.Diagnostics)
			requireReplaced(t, out)
			if got := plannedAttrs(t, schema, out)["collector_token"]; !got.Equal(tc.wantToken) {
				t.Errorf("planned collector_token = %s, want %s", got, tc.wantToken)
			}
		})
	}
}

func entraValue(schema *tfprotov6.Schema, categories ...string) tftypes.Value {
	values := make([]tftypes.Value, len(categories))
	for i, category := range categories {
		values[i] = str(category)
	}
	return tftypes.NewValue(schema.ValueType().(tftypes.Object).AttributeTypes["entra"], map[string]tftypes.Value{
		"categories":   tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, values),
		"from_own_hub": tftypes.NewValue(tftypes.Bool, nil),
	})
}

func TestAzureConnectionConfigValidation(t *testing.T) {
	server, resp := protocolServer(t)
	schema := resp.ResourceSchemas["streamsec_azure_connection"]
	many := make([]string, 500)
	for i := range many {
		many[i] = fmt.Sprintf("00000000-0000-0000-0000-%012x", i)
	}

	cases := []struct {
		name      string
		attrs     map[string]tftypes.Value
		wantError string
	}{
		{"tenant scope", nil, ""},
		{"subscriptions scope", map[string]tftypes.Value{"scope": str(azureScopeSubscriptions), "subscription_ids": strSet(connSubscriptionOne)}, ""},
		{"subscriptions scope needs subscription_ids", map[string]tftypes.Value{"scope": str(azureScopeSubscriptions)}, "subscription_ids"},
		{"tenant scope takes no subscription_ids", map[string]tftypes.Value{"subscription_ids": strSet(connSubscriptionOne)}, "subscription_ids"},
		{"empty subscription_ids", map[string]tftypes.Value{"scope": str(azureScopeSubscriptions), "subscription_ids": strSet()}, "subscription_ids"},
		{"subscription in uppercase", map[string]tftypes.Value{"scope": str(azureScopeSubscriptions),
			"subscription_ids": strSet("ABCDEF00-1111-2222-3333-444444444444")}, "subscription_ids"},
		{"unknown scope", map[string]tftypes.Value{"scope": str("everything")}, "scope"},
		{"blank display name", map[string]tftypes.Value{"display_name": str("  ")}, "display_name"},
		{"display name with a leading space", map[string]tftypes.Value{"display_name": str(" Main tenant")}, "display_name"},
		{"display name with a trailing newline", map[string]tftypes.Value{"display_name": str("Main tenant\n")}, "display_name"},
		{"display name with a leading vertical tab", map[string]tftypes.Value{"display_name": str("\vMain tenant")}, "display_name"},
		{"display name with a trailing no-break space", map[string]tftypes.Value{"display_name": str("Main tenant\u00a0")}, "display_name"},
		{"display name with a trailing unit separator", map[string]tftypes.Value{"display_name": str("Main tenant\x1f")}, "display_name"},
		{"display name with inner spaces", map[string]tftypes.Value{"display_name": str("Main\u00a0tenant")}, ""},
		{"display name of one letter", map[string]tftypes.Value{"display_name": str("M")}, ""},
		{"500 subscriptions", map[string]tftypes.Value{"scope": str(azureScopeSubscriptions), "subscription_ids": strSet(many...)}, ""},
		{"entra categories", map[string]tftypes.Value{"entra": entraValue(schema, "AuditLogs", "RiskyUsers", "EnrichedOffice365AuditLogs")}, ""},
		{"unknown entra category", map[string]tftypes.Value{"entra": entraValue(schema, "AuditLogs", "AllTheLogs")}, "entra"},
		{"unknown realtime", map[string]tftypes.Value{"realtime": str("kafka")}, "realtime"},
		{"own realtime needs own_hub", map[string]tftypes.Value{"realtime": str("own")}, "own_hub"},
		{"own realtime with own_hub", map[string]tftypes.Value{"realtime": str("own"), "own_hub": ownHubValue(schema, "ns", "hub")}, ""},
		{"own hub without a namespace", map[string]tftypes.Value{"realtime": str("own"), "own_hub": ownHubValue(schema, "", "hub")}, "own_hub"},
		{"own hub without a name", map[string]tftypes.Value{"realtime": str("own"), "own_hub": ownHubValue(schema, "ns", "")}, "own_hub"},
		{"empty tenant id", map[string]tftypes.Value{"tenant_id": str("")}, "tenant_id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := server.ValidateResourceConfig(context.Background(), &tfprotov6.ValidateResourceConfigRequest{
				TypeName: "streamsec_azure_connection",
				Config:   objectValue(t, schema, connectionAttrs(t, schema, tc.attrs)),
			})
			if err != nil {
				t.Fatalf("ValidateResourceConfig: %s", err)
			}
			requireProtocolErrorOn(t, out.Diagnostics, tc.wantError)
		})
	}
}

func requireProtocolErrorOn(t *testing.T, diags []*tfprotov6.Diagnostic, attribute string) {
	t.Helper()
	errs := protocolErrors(diags)
	if attribute == "" {
		if errs != "" {
			t.Fatalf("unexpected errors: %s", errs)
		}
		return
	}
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError && d.Attribute != nil && len(d.Attribute.Steps()) > 0 &&
			d.Attribute.Steps()[0] == tftypes.AttributeName(attribute) {
			return
		}
	}
	t.Fatalf("want an error on %s, got: %q", attribute, errs)
}

func requireReplaced(t *testing.T, out *tfprotov6.PlanResourceChangeResponse, names ...string) {
	t.Helper()
	var got, want []string
	for _, p := range out.RequiresReplace {
		got = append(got, p.String())
	}
	for _, name := range names {
		want = append(want, tftypes.NewAttributePath().WithAttributeName(name).String())
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("RequiresReplace = %v, want %v", got, want)
	}
}

func TestAzureConnectionSchemasAsTerraformSeesThem(t *testing.T) {
	_, resp := protocolServer(t)
	logsShape := map[string]wantAttribute{
		"realtime": {typ: tftypes.String, required: true},
		"own_hub":  {typ: tftypes.Object{AttributeTypes: map[string]tftypes.Type{"namespace": tftypes.String, "name": tftypes.String}}, optional: true},
		"entra": {typ: tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"categories": tftypes.List{ElementType: tftypes.String}, "from_own_hub": tftypes.Bool,
		}}, optional: true},
	}
	withLogs := func(attrs map[string]wantAttribute) map[string]wantAttribute {
		for name, want := range logsShape {
			attrs[name] = want
		}
		return attrs
	}

	cases := []struct {
		name  string
		attrs map[string]wantAttribute
	}{
		{"streamsec_azure_connection", withLogs(map[string]wantAttribute{
			"id":               {typ: tftypes.String, computed: true},
			"display_name":     {typ: tftypes.String, required: true},
			"tenant_id":        {typ: tftypes.String, required: true},
			"scope":            {typ: tftypes.String, required: true},
			"subscription_ids": {typ: stringSetType, optional: true},
			"collector":        {typ: tftypes.Bool, optional: true, computed: true},
			"short_id":         {typ: tftypes.String, computed: true},
			"app_id":           {typ: tftypes.String, computed: true},
			"connection_token": {typ: tftypes.String, computed: true, sensitive: true},
			"collector_token":  {typ: tftypes.String, computed: true, sensitive: true},
			"bound":            {typ: tftypes.Bool, computed: true},
			"setup_step":       {typ: tftypes.String, computed: true},
		})},
		{"streamsec_azure_connection_ack", withLogs(map[string]wantAttribute{
			"connection_id":             {typ: tftypes.String, required: true},
			"own_app_client_id":         {typ: tftypes.String, optional: true},
			"own_app_client_secret":     {typ: tftypes.String, optional: true, sensitive: true},
			"management_groups":         {typ: stringSetType, optional: true},
			"excluded_subscription_ids": {typ: stringSetType, optional: true, computed: true},
			"auto_onboard":              {typ: tftypes.Bool, optional: true, computed: true},
			"bound":                     {typ: tftypes.Bool, computed: true},
			"setup_step":                {typ: tftypes.String, computed: true},
		})},
		{"streamsec_azure_tenant", map[string]wantAttribute{
			"id":            {typ: tftypes.String, computed: true},
			"tenant_id":     {typ: tftypes.String, required: true},
			"display_name":  {typ: tftypes.String, required: true},
			"account_token": {typ: tftypes.String, computed: true},
		}},
		{"streamsec_azure_tenant_ack", map[string]wantAttribute{
			"id":            {typ: tftypes.String, computed: true},
			"tenant_id":     {typ: tftypes.String, required: true},
			"client_id":     {typ: tftypes.String, required: true},
			"client_secret": {typ: tftypes.String, required: true, sensitive: true},
			"subscriptions": {typ: tftypes.List{ElementType: tftypes.String}, required: true},
			"account_token": {typ: tftypes.String, computed: true},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			schema := resp.ResourceSchemas[tc.name]
			if schema == nil {
				t.Fatal("not registered with the provider")
			}
			got := map[string]*tfprotov6.SchemaAttribute{}
			for _, a := range schema.Block.Attributes {
				got[a.Name] = a
			}
			if len(got) != len(tc.attrs) {
				t.Errorf("%d attributes, want exactly %d", len(got), len(tc.attrs))
			}
			for name, want := range tc.attrs {
				a, ok := got[name]
				if !ok {
					t.Errorf("missing attribute %s", name)
					continue
				}
				if !a.ValueType().Equal(want.typ) || a.Required != want.required || a.Optional != want.optional ||
					a.Computed != want.computed || a.Sensitive != want.sensitive {
					t.Errorf("%s = {type %s required %v optional %v computed %v sensitive %v}, want %+v",
						name, a.ValueType(), a.Required, a.Optional, a.Computed, a.Sensitive, want)
				}
			}
		})
	}

	for name, want := range map[string]string{"streamsec_azure_connection": "[delete]", "streamsec_azure_connection_ack": "[create update]"} {
		blocks := resp.ResourceSchemas[name].Block.BlockTypes
		if len(blocks) != 1 || blocks[0].TypeName != "timeouts" {
			t.Errorf("%s blocks = %v, want only timeouts", name, blocks)
			continue
		}
		var names []string
		for _, a := range blocks[0].Block.Attributes {
			names = append(names, a.Name)
		}
		if fmt.Sprint(names) != want {
			t.Errorf("%s timeouts = %v, want %s", name, names, want)
		}
	}
}
