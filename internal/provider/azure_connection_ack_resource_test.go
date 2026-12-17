package provider

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"terraform-provider-streamsec/internal/client"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-log/tflogtest"
)

const (
	ackSignInPath        = connPath + "/sign-in"
	ackOwnAppPath        = connPath + "/own-app"
	ackSecretPath        = connPath + "/secret"
	ackVerifyConsentPath = connPath + "/verify-consent"
	ackLogsPath          = connPath + "/logs"
	ackVerifyPath        = connPath + "/verify"
	ackSelectionPath     = connPath + "/selection"
	ackCheckPath         = connPath + "/check"
	ackSubscriptionsPath = connPath + "/subscriptions"
	ackGroupsRemovePath  = connPath + "/groups/remove"
	ackClientID          = "bbbbbbbb-0000-0000-0000-000000000002"
	ackClientSecret      = "Qx8~secret-value-0123456789abcdefghijkl"
)

var (
	ackGetCall        = apiCall{Method: http.MethodGet, URI: connPath}
	ackConsentCall    = apiCall{Method: http.MethodPost, URI: ackVerifyConsentPath}
	ackVerifyCall     = apiCall{Method: http.MethodPost, URI: ackVerifyPath}
	ackStreamSignIn   = apiCall{Method: http.MethodPut, URI: ackSignInPath, Body: map[string]interface{}{"own_app": false}}
	ackDefaultLogsPut = apiCall{Method: http.MethodPut, URI: ackLogsPath, Body: map[string]interface{}{
		"realtime": "stream", "own_hub": nil,
		"entra": map[string]interface{}{"on": true, "categories": []interface{}{"AuditLogs", "SignInLogs"}, "from_own_hub": false},
	}}
	ackOwnAppCall = apiCall{Method: http.MethodPost, URI: ackOwnAppPath, Body: map[string]interface{}{
		"client_id": ackClientID, "client_secret": ackClientSecret,
	}}
	ackSelectionPut = apiCall{Method: http.MethodPut, URI: ackSelectionPath, Body: map[string]interface{}{
		"unticked_subscription_ids": []interface{}{connSubscriptionTwo}, "auto_onboard": false,
	}}
)

func fastPolls(t *testing.T) {
	t.Helper()
	was, wasGroups := azureConnectionPollInterval, azureGroupPollInterval
	azureConnectionPollInterval, azureGroupPollInterval = time.Millisecond, time.Millisecond
	t.Cleanup(func() { azureConnectionPollInterval, azureGroupPollInterval = was, wasGroups })
}

func ackTimeouts(create string) timeouts.Value {
	attrTypes := map[string]attr.Type{"create": types.StringType, "update": types.StringType}
	if create == "" {
		return timeouts.Value{Object: types.ObjectNull(attrTypes)}
	}
	return timeouts.Value{Object: types.ObjectValueMust(attrTypes, map[string]attr.Value{
		"create": types.StringValue(create), "update": types.StringNull(),
	})}
}

func azureAckPlan() AzureConnectionAckResourceModel {
	return AzureConnectionAckResourceModel{
		ConnectionID:            types.StringValue(connID),
		OwnAppClientID:          types.StringNull(),
		OwnAppClientSecret:      types.StringNull(),
		Realtime:                types.StringValue("stream"),
		Entra:                   &azureEntraModel{Categories: []string{"AuditLogs", "SignInLogs"}, FromOwnHub: types.BoolNull()},
		ManagementGroups:        types.SetNull(types.StringType),
		ExcludedSubscriptionIDs: stringSet(connSubscriptionTwo),
		AutoOnboard:             types.BoolValue(false),
		Bound:                   types.BoolUnknown(),
		SetupStep:               types.StringUnknown(),
		Timeouts:                ackTimeouts(""),
	}
}

func subscriptionsAckPlan() AzureConnectionAckResourceModel {
	plan := azureAckPlan()
	plan.ExcludedSubscriptionIDs = stringSet()
	plan.AutoOnboard = types.BoolValue(true)
	return plan
}

func ownAppPlan() AzureConnectionAckResourceModel {
	plan := azureAckPlan()
	plan.OwnAppClientID = types.StringValue(ackClientID)
	plan.OwnAppClientSecret = types.StringValue(ackClientSecret)
	return plan
}

func azureAckState() AzureConnectionAckResourceModel {
	state := azureAckPlan()
	state.Bound = types.BoolValue(true)
	state.SetupStep = types.StringValue("done")
	return state
}

func pendingConnection(scope, auth, step string, missing ...string) string {
	quoted := make([]string, len(missing))
	for i, permission := range missing {
		quoted[i] = fmt.Sprintf("%q", permission)
	}
	clientID := ""
	if auth == azureAuthOwnApp && step != azureStepApprove {
		clientID = fmt.Sprintf(`"client_id":%q,`, ackClientID)
	}
	return fmt.Sprintf(`{"_id":%q,"display_name":"Main tenant","tenant_id":%q,"scope":%q,"short_id":"ab12","connection_token":%q,%s`+
		`"setup_step":%q,"bound":false,"auth":%q,"app_id":%q,"consent":{"missing":[%s]}}`,
		connID, connTenant, scope, connToken, clientID, step, auth, connAppID, strings.Join(quoted, ","))
}

func consentAnswer(state, step string, missing ...string) fakeResponse {
	return fakeResponse{200, fmt.Sprintf(`{"state":%q,"connection":%s}`, state, pendingConnection("tenant", azureAuthStreamApp, step, missing...))}
}

func verifyAnswer(state string) fakeResponse {
	return fakeResponse{200, fmt.Sprintf(`{"state":%q,"deployments":[{"group":"mg-prod","name":"streamsec-ab12","state":"Running"}]}`, state)}
}

func boundAnswer(scope string) fakeResponse {
	return fakeResponse{200, `{"state":"bound","deployments":[{"group":"mg-prod","name":"streamsec-ab12","state":"Succeeded"}],` +
		`"connection":` + connectionJSON(scope, azureAuthStreamApp, azureStepScan, true) + `}`}
}

func doneConnection(scope string) fakeResponse {
	return fakeResponse{200, selectedConnection(scope, false, connSubscriptionTwo)}
}

func selectedConnection(scope string, autoOnboard bool, unscanned ...string) string {
	quoted := make([]string, len(unscanned))
	for i, id := range unscanned {
		quoted[i] = fmt.Sprintf("%q", id)
	}
	return boundConnectionJSON(scope, azureAuthStreamApp, azureStepDone, boundAccountFields{
		listed: tenantSubscriptionsJSON(true), unscanned: "[" + strings.Join(quoted, ",") + "]", autoOnboard: autoOnboard,
	})
}

func ownAppAccount(step, clientID string, extra string) string {
	return boundConnectionJSON("tenant", azureAuthOwnApp, step, boundAccountFields{
		listed: tenantSubscriptionsJSON(true), unscanned: fmt.Sprintf(`[%q]`, connSubscriptionTwo),
		extra: fmt.Sprintf(`,"client_id":%q`, clientID) + extra,
	})
}

func verifiedAnswer(connection string) fakeResponse {
	return fakeResponse{200, `{"state":"bound","connection":` + connection + `}`}
}

func unlistedConnection(scope string) string {
	return boundConnectionJSON(scope, azureAuthStreamApp, azureStepScan, boundAccountFields{listed: tenantSubscriptionsJSON(false)})
}

func requireBoundState(t *testing.T, state tfsdk.State, step string) {
	t.Helper()
	var got AzureConnectionAckResourceModel
	getState(t, state, &got)
	if !got.Bound.ValueBool() || got.SetupStep.ValueString() != step {
		t.Errorf("state bound = %s, setup_step = %s, want true and %s", got.Bound, got.SetupStep, step)
	}
}

func repeat(call apiCall, times int) []apiCall {
	calls := make([]apiCall, times)
	for i := range calls {
		calls[i] = call
	}
	return calls
}

func calls(groups ...[]apiCall) []apiCall {
	var all []apiCall
	for _, group := range groups {
		all = append(all, group...)
	}
	return all
}

func one(call apiCall) []apiCall { return []apiCall{call} }

func TestAzureConnectionAckCreateWithStreamsApp(t *testing.T) {
	fastPolls(t)
	api, c := newFakeAPI(t, map[string]fakeResponse{
		"GET " + connPath:         {200, pendingConnection("tenant", azureAuthStreamApp, azureStepApprove)},
		"PUT " + ackSignInPath:    {200, pendingConnection("tenant", azureAuthStreamApp, azureStepApprove)},
		"PUT " + ackLogsPath:      {200, pendingConnection("tenant", azureAuthStreamApp, azureStepInstall)},
		"PUT " + ackSelectionPath: doneConnection("tenant"),
	})
	api.queue("POST "+ackVerifyConsentPath,
		consentAnswer("waiting", azureStepApprove),
		consentAnswer("approved", azureStepAccess, "AuditLog.Read.All"),
		consentAnswer("approved", azureStepAccess))
	api.queue("POST "+ackVerifyPath, verifyAnswer("waiting"), verifyAnswer("running"), boundAnswer("tenant"))
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	state, diags := doCreate(t, r, s, azureAckPlan())
	requireNoDiags(t, diags)

	api.expectCalls(calls(one(ackGetCall), one(ackStreamSignIn), repeat(ackConsentCall, 3), one(ackDefaultLogsPut),
		repeat(ackVerifyCall, 3), one(ackSelectionPut))...)
	requireBoundState(t, state, "done")
}

func TestAzureConnectionAckCreateWithOwnApp(t *testing.T) {
	fastPolls(t)
	api, c := newFakeAPI(t, map[string]fakeResponse{
		"GET " + connPath:         {200, pendingConnection("tenant", azureAuthStreamApp, azureStepApprove)},
		"PUT " + ackSignInPath:    {200, pendingConnection("tenant", azureAuthOwnApp, azureStepApprove)},
		"POST " + ackOwnAppPath:   {200, pendingConnection("tenant", azureAuthOwnApp, azureStepAccess, "AuditLog.Read.All")},
		"PUT " + ackLogsPath:      {200, pendingConnection("tenant", azureAuthOwnApp, azureStepInstall)},
		"POST " + ackVerifyPath:   boundAnswer("tenant"),
		"PUT " + ackSelectionPath: doneConnection("tenant"),
	})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	state, diags := doCreate(t, r, s, ownAppPlan())
	requireNoDiags(t, diags)

	api.expectCalls(ackGetCall,
		apiCall{Method: http.MethodPut, URI: ackSignInPath, Body: map[string]interface{}{"own_app": true}},
		apiCall{Method: http.MethodPost, URI: ackOwnAppPath, Body: map[string]interface{}{"client_id": ackClientID, "client_secret": ackClientSecret}},
		ackDefaultLogsPut, ackVerifyCall, ackSelectionPut)
	for _, call := range api.recorded() {
		if call.URI != ackOwnAppPath && strings.Contains(jsonOf(t, call.Body), ackClientSecret) {
			t.Errorf("the client secret went to %s %s", call.Method, call.URI)
		}
	}
	requireBoundState(t, state, "done")
}

func TestAzureConnectionAckCreateWaitsForAzureToKnowANewOwnApp(t *testing.T) {
	fastPolls(t)
	api, c := newFakeAPI(t, map[string]fakeResponse{
		"GET " + connPath:         {200, pendingConnection("tenant", azureAuthStreamApp, azureStepApprove)},
		"PUT " + ackSignInPath:    {200, pendingConnection("tenant", azureAuthOwnApp, azureStepApprove)},
		"PUT " + ackLogsPath:      {200, pendingConnection("tenant", azureAuthOwnApp, azureStepInstall)},
		"POST " + ackVerifyPath:   boundAnswer("tenant"),
		"PUT " + ackSelectionPath: doneConnection("tenant"),
	})
	api.queue("POST "+ackOwnAppPath,
		fakeResponse{400, `{"error":"No app with this client ID in 3f1c8e2a-6b4d-4f0e-9a7c-2d5b8e1f4a60. Paste the clientId the commands printed."}`},
		fakeResponse{400, `{"error":"Azure didn’t accept this secret for app 22222222…. Nothing was saved."}`},
		fakeResponse{200, pendingConnection("tenant", azureAuthOwnApp, azureStepAccess, "AuditLog.Read.All")})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	state, diags := doCreate(t, r, s, ownAppPlan())
	requireNoDiags(t, diags)

	ownApp := apiCall{Method: http.MethodPost, URI: ackOwnAppPath, Body: map[string]interface{}{"client_id": ackClientID, "client_secret": ackClientSecret}}
	api.expectCalls(ackGetCall, apiCall{Method: http.MethodPut, URI: ackSignInPath, Body: map[string]interface{}{"own_app": true}},
		ownApp, ownApp, ownApp, ackDefaultLogsPut, ackVerifyCall, ackSelectionPut)
	requireBoundState(t, state, "done")
}

func TestAzureConnectionAckCreateStopsWaitingForAnOwnAppAzureNeverKnows(t *testing.T) {
	fastPolls(t)
	was := azureSecretPropagation
	azureSecretPropagation = 30 * time.Millisecond
	t.Cleanup(func() { azureSecretPropagation = was })
	_, c := newFakeAPI(t, map[string]fakeResponse{
		"GET " + connPath:       {200, pendingConnection("tenant", azureAuthStreamApp, azureStepApprove)},
		"PUT " + ackSignInPath:  {200, pendingConnection("tenant", azureAuthOwnApp, azureStepApprove)},
		"POST " + ackOwnAppPath: {400, `{"error":"No app with this client ID in 3f1c8e2a-6b4d-4f0e-9a7c-2d5b8e1f4a60. Paste the clientId the commands printed."}`},
	})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	_, diags := doCreate(t, r, s, ownAppPlan())

	requireError(t, diags, "checking the own app's sign-in", "No app with this client ID")
}

func TestAzureConnectionAckConsentTimeout(t *testing.T) {
	cases := []struct {
		name   string
		answer fakeResponse
		want   []string
	}{
		{"permissions still missing", consentAnswer("approved", azureStepAccess, "AuditLog.Read.All", "Directory.Read.All"),
			[]string{"timed out", "AuditLog.Read.All, Directory.Read.All", "apply again"}},
		{"never approved", consentAnswer("waiting", azureStepApprove),
			[]string{"timed out", "to be approved in the tenant", "apply again"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fastPolls(t)
			api, c := newFakeAPI(t, map[string]fakeResponse{
				"GET " + connPath:              {200, pendingConnection("tenant", azureAuthStreamApp, azureStepApprove)},
				"PUT " + ackSignInPath:         {200, pendingConnection("tenant", azureAuthStreamApp, azureStepApprove)},
				"POST " + ackVerifyConsentPath: tc.answer,
			})
			r := NewAzureConnectionAckResource()
			s := configured(t, r, c)

			plan := azureAckPlan()
			plan.Timeouts = ackTimeouts("300ms")
			state, diags := doCreate(t, r, s, plan)

			requireError(t, diags, tc.want...)
			if !state.Raw.IsNull() {
				t.Errorf("an unfinished connection was saved: %v", state.Raw)
			}
			for _, call := range api.recorded() {
				if call.URI == ackLogsPath {
					t.Errorf("logs were saved before the app was approved")
				}
			}
		})
	}
}

func TestAzureConnectionAckInstallFailedNamesEachFailedDeployment(t *testing.T) {
	cases := []struct {
		name        string
		deployments string
		want        []string
		notWant     string
	}{
		{"management group", `[{"group":"mg-prod","name":"streamsec-ab12","state":"Failed","correlation_id":"corr-prod"},` +
			`{"group":"mg-dev","name":"streamsec-ab12","state":"Succeeded","correlation_id":"corr-dev"}]`,
			[]string{"management group mg-prod", "streamsec-ab12 failed", "correlation id corr-prod"}, "mg-dev"},
		{"subscription", `[{"subscription_id":"` + connSubscriptionOne + `","name":"streamsec-ab12-hub","state":"Canceled","correlation_id":"corr-sub"}]`,
			[]string{"subscription " + connSubscriptionOne, "streamsec-ab12-hub canceled", "correlation id corr-sub"}, "management group"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fastPolls(t)
			api, c := newFakeAPI(t, map[string]fakeResponse{
				"GET " + connPath:    {200, pendingConnection("tenant", azureAuthStreamApp, azureStepInstall)},
				"PUT " + ackLogsPath: {200, pendingConnection("tenant", azureAuthStreamApp, azureStepInstall)},
				"POST " + ackVerifyPath: {200, `{"state":"failed","deployments":` + tc.deployments +
					`,"error":"The install didn’t finish in Azure. Open it there to see why, then run it again."}`},
			})
			r := NewAzureConnectionAckResource()
			s := configured(t, r, c)

			state, diags := doCreate(t, r, s, azureAckPlan())

			requireError(t, diags, append(tc.want, "the install failed in Azure", "didn’t finish in Azure")...)
			if strings.Contains(diagsText(diags), tc.notWant) {
				t.Errorf("error %q names %q, which did not fail", diagsText(diags), tc.notWant)
			}
			api.expectCalls(ackGetCall, ackDefaultLogsPut, ackVerifyCall)
			if !state.Raw.IsNull() {
				t.Errorf("a failed install was saved: %v", state.Raw)
			}
		})
	}
}

func TestAzureConnectionAckInstallTimeout(t *testing.T) {
	cases := []struct {
		state string
		want  string
	}{
		{"waiting", "find the install records"},
		{"running", "still running"},
	}
	for _, tc := range cases {
		t.Run(tc.state, func(t *testing.T) {
			fastPolls(t)
			_, c := newFakeAPI(t, map[string]fakeResponse{
				"GET " + connPath:       {200, pendingConnection("tenant", azureAuthStreamApp, azureStepInstall)},
				"PUT " + ackLogsPath:    {200, pendingConnection("tenant", azureAuthStreamApp, azureStepInstall)},
				"POST " + ackVerifyPath: verifyAnswer(tc.state),
			})
			r := NewAzureConnectionAckResource()
			s := configured(t, r, c)

			plan := azureAckPlan()
			plan.Timeouts = ackTimeouts("300ms")
			_, diags := doCreate(t, r, s, plan)

			requireError(t, diags, "timed out", tc.want)
		})
	}
}

func TestAzureConnectionAckCreateResumes(t *testing.T) {
	cases := []struct {
		name    string
		plan    AzureConnectionAckResourceModel
		current string
		consent []fakeResponse
		want    []apiCall
	}{
		{"from access while permissions propagate", azureAckPlan(),
			pendingConnection("tenant", azureAuthStreamApp, azureStepAccess, "Directory.Read.All"),
			[]fakeResponse{consentAnswer("approved", azureStepAccess, "Directory.Read.All"), consentAnswer("approved", azureStepAccess)},
			calls(one(ackGetCall), repeat(ackConsentCall, 2), one(ackDefaultLogsPut), one(ackVerifyCall), one(ackSelectionPut))},
		{"from access with every permission", azureAckPlan(), pendingConnection("tenant", azureAuthStreamApp, azureStepAccess), nil,
			[]apiCall{ackGetCall, ackDefaultLogsPut, ackVerifyCall, ackSelectionPut}},
		{"from access with the own app", ownAppPlan(), pendingConnection("tenant", azureAuthOwnApp, azureStepAccess, "AuditLog.Read.All"), nil,
			[]apiCall{ackGetCall, ackOwnAppCall, ackDefaultLogsPut, ackVerifyCall, ackSelectionPut}},
		{"from install", azureAckPlan(), pendingConnection("tenant", azureAuthStreamApp, azureStepInstall), nil,
			[]apiCall{ackGetCall, ackDefaultLogsPut, ackVerifyCall, ackSelectionPut}},
		{"from the subscriptions choice", azureAckPlan(), connectionJSON("tenant", azureAuthStreamApp, azureStepScan, true), nil,
			[]apiCall{ackGetCall, ackSelectionPut}},
		{"already done", azureAckPlan(), selectedConnection("tenant", false, connSubscriptionTwo), nil,
			[]apiCall{ackGetCall}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fastPolls(t)
			api, c := newFakeAPI(t, map[string]fakeResponse{
				"GET " + connPath:         {200, tc.current},
				"PUT " + ackLogsPath:      {200, pendingConnection("tenant", azureAuthStreamApp, azureStepInstall)},
				"POST " + ackOwnAppPath:   {200, pendingConnection("tenant", azureAuthOwnApp, azureStepAccess)},
				"POST " + ackVerifyPath:   boundAnswer("tenant"),
				"PUT " + ackSelectionPath: doneConnection("tenant"),
			})
			if tc.consent != nil {
				api.queue("POST "+ackVerifyConsentPath, tc.consent...)
			}
			r := NewAzureConnectionAckResource()
			s := configured(t, r, c)

			state, diags := doCreate(t, r, s, tc.plan)
			requireNoDiags(t, diags)

			api.expectCalls(tc.want...)
			requireBoundState(t, state, "done")
		})
	}
}

func TestAzureConnectionAckCreateRefusesAnotherSignIn(t *testing.T) {
	ownAppInstall := strings.Replace(pendingConnection("tenant", azureAuthOwnApp, azureStepInstall), ackClientID, connAppID, 1)
	cases := []struct {
		name    string
		current string
		plan    AzureConnectionAckResourceModel
		want    []string
	}{
		{"bound with its own app, configured with Stream's", ownAppAccount("done", ackClientID, ""), azureAckPlan(),
			[]string{"already signs in with own_app"}},
		{"bound with Stream's app, configured with an own app", selectedConnection("tenant", false, connSubscriptionTwo), ownAppPlan(),
			[]string{"already signs in with stream_app"}},
		{"installing with another own app", ownAppInstall, ownAppPlan(),
			[]string{"signs in with own app " + connAppID + ", not " + ackClientID, "set own_app_client_id to " + connAppID}},
		{"bound with another own app", ownAppAccount("done", connAppID, ""), ownAppPlan(),
			[]string{"signs in with own app " + connAppID + ", not " + ackClientID}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {200, tc.current}})
			r := NewAzureConnectionAckResource()
			s := configured(t, r, c)

			state, diags := doCreate(t, r, s, tc.plan)

			requireError(t, diags, tc.want...)
			api.expectCalls(ackGetCall)
			if !state.Raw.IsNull() {
				t.Errorf("state = %v, want none", state.Raw)
			}
		})
	}
}

func TestAzureConnectionAckCreateResumesWithTheOwnAppsSecret(t *testing.T) {
	cases := []struct {
		name    string
		current string
		want    []apiCall
	}{
		{"from install, saved after the bind", pendingConnection("tenant", azureAuthOwnApp, azureStepInstall),
			[]apiCall{ackGetCall, ackDefaultLogsPut, ackVerifyCall, secretRotationCall(ackClientSecret), ackSelectionPut}},
		{"bound, with the client id in another case", ownAppAccount("done", strings.ToUpper(ackClientID), ""),
			[]apiCall{ackGetCall, secretRotationCall(ackClientSecret)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fastPolls(t)
			api, c := newFakeAPI(t, map[string]fakeResponse{
				"GET " + connPath:         {200, tc.current},
				"PUT " + ackLogsPath:      {200, pendingConnection("tenant", azureAuthOwnApp, azureStepInstall)},
				"POST " + ackVerifyPath:   {200, `{"state":"bound","deployments":[],"connection":` + ownAppAccount(azureStepScan, ackClientID, "") + `}`},
				"PUT " + ackSecretPath:    {200, `{"end_date":null,"unchanged":false}`},
				"PUT " + ackSelectionPath: {200, ownAppAccount("done", ackClientID, "")},
			})
			r := NewAzureConnectionAckResource()
			s := configured(t, r, c)

			state, diags := doCreate(t, r, s, ownAppPlan())
			requireNoDiags(t, diags)

			api.expectCalls(tc.want...)
			requireBoundState(t, state, "done")
		})
	}
}

func TestAzureConnectionAckCreateChecksPendingLogsChanges(t *testing.T) {
	pending := `,"pending_changes":{"realtime":"off","saved_at":"2026-12-14T10:00:00+00:00"}`
	current := boundConnectionJSON("tenant", azureAuthStreamApp, "done", boundAccountFields{
		listed: tenantSubscriptionsJSON(true), unscanned: fmt.Sprintf(`[%q]`, connSubscriptionTwo), extra: pending,
	})
	check := apiCall{Method: http.MethodPost, URI: ackCheckPath}

	t.Run("checked", func(t *testing.T) {
		api, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {200, current}, "POST " + ackCheckPath: {200, `{}`}})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		state, diags := doCreate(t, r, s, azureAckPlan())
		requireNoDiags(t, diags)

		api.expectCalls(ackGetCall, check)
		requireBoundState(t, state, "done")
	})

	t.Run("check refused", func(t *testing.T) {
		_, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {200, current}, "POST " + ackCheckPath: {409, `{"error":"This tenant is being removed."}`}})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		state, diags := doCreate(t, r, s, azureAckPlan())

		requireError(t, diags, "checking the changed logs in Azure", "409")
		if !state.Raw.IsNull() {
			t.Errorf("state = %v, want none", state.Raw)
		}
	})

	t.Run("gateway error retried", func(t *testing.T) {
		fastPolls(t)
		api, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {200, current}})
		api.queue("POST "+ackCheckPath, fakeResponse{503, `Service Unavailable`}, fakeResponse{200, `{}`})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		state, diags := doCreate(t, r, s, azureAckPlan())
		requireNoDiags(t, diags)

		api.expectCalls(ackGetCall, check, check)
		requireBoundState(t, state, "done")
	})
}

func TestAzureConnectionAckCreateReconcilesADoneConnection(t *testing.T) {
	cases := []struct {
		name    string
		current string
		want    []apiCall
	}{
		{"same subscriptions", selectedConnection("tenant", false, connSubscriptionTwo), []apiCall{ackGetCall}},
		{"other subscriptions", selectedConnection("management_groups", true, connSubscriptionOne), []apiCall{ackGetCall,
			{Method: http.MethodPut, URI: ackSubscriptionsPath, Body: map[string]interface{}{
				"unticked_subscription_ids": []interface{}{connSubscriptionTwo}, "auto_onboard": false,
				"seen_unticked_subscription_ids": []interface{}{connSubscriptionOne},
			}}}},
		{"other auto onboard", selectedConnection("tenant", true, connSubscriptionTwo), []apiCall{ackGetCall,
			{Method: http.MethodPut, URI: ackSubscriptionsPath, Body: map[string]interface{}{
				"unticked_subscription_ids": []interface{}{connSubscriptionTwo}, "auto_onboard": false,
				"seen_unticked_subscription_ids": []interface{}{connSubscriptionTwo},
			}}}},
		{"subscriptions held back with auto onboard off", selectedConnection("tenant", false, connSubscriptionOne, connSubscriptionTwo), []apiCall{ackGetCall,
			{Method: http.MethodPut, URI: ackSubscriptionsPath, Body: map[string]interface{}{
				"unticked_subscription_ids": []interface{}{connSubscriptionTwo}, "auto_onboard": false,
				"seen_unticked_subscription_ids": []interface{}{connSubscriptionTwo},
			}}}},
		{"subscriptions connection", selectedConnection(azureScopeSubscriptions, false), []apiCall{ackGetCall}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api, c := newFakeAPI(t, map[string]fakeResponse{
				"GET " + connPath:             {200, tc.current},
				"PUT " + ackSubscriptionsPath: {200, `{}`},
			})
			r := NewAzureConnectionAckResource()
			s := configured(t, r, c)

			plan := azureAckPlan()
			if strings.Contains(tc.current, `"scope":"`+azureScopeSubscriptions+`"`) {
				plan = subscriptionsAckPlan()
			}
			state, diags := doCreate(t, r, s, plan)
			requireNoDiags(t, diags)

			api.expectCalls(tc.want...)
			requireBoundState(t, state, "done")
		})
	}
}

func TestAzureConnectionAckCreateReconcileFailureIsAnError(t *testing.T) {
	_, c := newFakeAPI(t, map[string]fakeResponse{
		"GET " + connPath:             {200, selectedConnection("tenant", true)},
		"PUT " + ackSubscriptionsPath: {422, `{"error":"Not subscriptions of this tenant: ` + connSubscriptionTwo + `"}`},
	})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	state, diags := doCreate(t, r, s, azureAckPlan())

	requireError(t, diags, "changing which subscriptions Stream Security scans", "422", "Not subscriptions of this tenant")
	if !state.Raw.IsNull() {
		t.Errorf("state = %v, want none", state.Raw)
	}
}

func TestAzureConnectionAckSubscriptionsScopeWaitsUntilStreamFinishesIt(t *testing.T) {
	fastPolls(t)
	api, c := newFakeAPI(t, map[string]fakeResponse{
		"GET " + connPath:    {200, pendingConnection(azureScopeSubscriptions, azureAuthStreamApp, azureStepInstall)},
		"PUT " + ackLogsPath: {200, pendingConnection(azureScopeSubscriptions, azureAuthStreamApp, azureStepInstall)},
	})
	api.queue("POST "+ackVerifyPath, boundAnswer(azureScopeSubscriptions),
		verifiedAnswer(connectionJSON(azureScopeSubscriptions, azureAuthStreamApp, azureStepScan, true)),
		verifiedAnswer(connectionJSON(azureScopeSubscriptions, azureAuthStreamApp, "done", true)))
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	state, diags := doCreate(t, r, s, subscriptionsAckPlan())
	requireNoDiags(t, diags)

	api.expectCalls(calls(one(ackGetCall), one(ackDefaultLogsPut), repeat(ackVerifyCall, 3))...)
	requireBoundState(t, state, "done")
}

func TestAzureConnectionAckListsTheTenantsSubscriptionsBeforeTheSelection(t *testing.T) {
	for _, scope := range []string{"tenant", "management_groups"} {
		t.Run(scope, func(t *testing.T) {
			fastPolls(t)
			api, c := newFakeAPI(t, map[string]fakeResponse{
				"GET " + connPath:         {200, unlistedConnection(scope)},
				"PUT " + ackSelectionPath: doneConnection(scope),
			})
			api.queue("POST "+ackVerifyPath, verifiedAnswer(unlistedConnection(scope)),
				verifiedAnswer(connectionJSON(scope, azureAuthStreamApp, azureStepScan, true)))
			r := NewAzureConnectionAckResource()
			s := configured(t, r, c)

			state, diags := doCreate(t, r, s, azureAckPlan())
			requireNoDiags(t, diags)

			api.expectCalls(ackGetCall, ackVerifyCall, ackVerifyCall, ackSelectionPut)
			requireBoundState(t, state, "done")
		})
	}
}

func TestAzureConnectionAckScanStepTimeout(t *testing.T) {
	cases := []struct {
		name    string
		current string
		want    string
	}{
		{"subscriptions never listed", unlistedConnection("tenant"), "list the tenant's subscriptions"},
		{"subscriptions connection never finished", connectionJSON(azureScopeSubscriptions, azureAuthStreamApp, azureStepScan, true),
			"start scanning the connection's subscriptions"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fastPolls(t)
			api, c := newFakeAPI(t, map[string]fakeResponse{
				"GET " + connPath:       {200, tc.current},
				"POST " + ackVerifyPath: verifiedAnswer(tc.current),
			})
			r := NewAzureConnectionAckResource()
			s := configured(t, r, c)

			plan := azureAckPlan()
			if strings.Contains(tc.current, `"scope":"`+azureScopeSubscriptions+`"`) {
				plan = subscriptionsAckPlan()
			}
			plan.Timeouts = ackTimeouts("300ms")
			state, diags := doCreate(t, r, s, plan)

			requireError(t, diags, "timed out", tc.want)
			for _, call := range api.recorded() {
				if call.URI == ackSelectionPath {
					t.Errorf("the selection was saved before Stream listed the subscriptions")
				}
			}
			if !state.Raw.IsNull() {
				t.Errorf("state = %v, want none", state.Raw)
			}
		})
	}
}

func TestAzureConnectionAckRefusesASignInChosenOtherwise(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{
		"GET " + connPath: {200, pendingConnection("tenant", azureAuthStreamApp, azureStepAccess)},
	})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	state, diags := doCreate(t, r, s, ownAppPlan())

	requireError(t, diags, "already signs in with stream_app", "past the approve step")
	api.expectCalls(ackGetCall)
	if !state.Raw.IsNull() {
		t.Errorf("state = %v, want none", state.Raw)
	}
}

func TestAzureConnectionAckStepErrorsShowStreamsReason(t *testing.T) {
	_, c := newFakeAPI(t, map[string]fakeResponse{
		"GET " + connPath:         {200, connectionJSON("tenant", azureAuthStreamApp, azureStepScan, true)},
		"PUT " + ackSelectionPath: {409, `{"error":"Stream can’t list this tenant’s subscriptions yet."}`},
	})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	state, diags := doCreate(t, r, s, azureAckPlan())

	requireError(t, diags, "Unable to connect the Azure tenant", "saving which subscriptions", "409", "can’t list this tenant’s subscriptions yet")
	if !state.Raw.IsNull() {
		t.Errorf("state = %v, want none until the selection is saved", state.Raw)
	}
}

func installedGroups(groups ...string) fakeResponse {
	return fakeResponse{200, boundConnectionJSON("management_groups", azureAuthStreamApp, azureStepDone, boundAccountFields{
		listed: tenantSubscriptionsJSON(true), unscanned: fmt.Sprintf(`[%q]`, connSubscriptionTwo),
		groups: `["` + strings.Join(groups, `","`) + `"]`,
	})}
}

func secretRotationCall(secret string) apiCall {
	return apiCall{Method: http.MethodPut, URI: ackSecretPath, Body: map[string]interface{}{"client_secret": secret}}
}

func TestAzureConnectionAckUpdate(t *testing.T) {
	groups := func(ids ...string) types.Set { return stringSet(ids...) }
	check := apiCall{Method: http.MethodPost, URI: ackCheckPath}
	ownApp := func(secret string) func(*AzureConnectionAckResourceModel) {
		return func(m *AzureConnectionAckResourceModel) {
			m.OwnAppClientID = types.StringValue(ackClientID)
			m.OwnAppClientSecret = types.StringValue(secret)
		}
	}
	remove := func(ids ...interface{}) apiCall {
		return apiCall{Method: http.MethodPost, URI: ackGroupsRemovePath, Body: map[string]interface{}{"management_groups": ids}}
	}
	subscriptions := func(excluded []interface{}, autoOnboard bool, seen []interface{}) apiCall {
		return apiCall{Method: http.MethodPut, URI: ackSubscriptionsPath, Body: map[string]interface{}{
			"unticked_subscription_ids": excluded, "auto_onboard": autoOnboard, "seen_unticked_subscription_ids": seen,
		}}
	}

	cases := []struct {
		name  string
		prior func(*AzureConnectionAckResourceModel)
		plan  func(*AzureConnectionAckResourceModel)
		want  []apiCall
	}{
		{"nothing to send", nil, func(m *AzureConnectionAckResourceModel) { m.Timeouts = ackTimeouts("1h") }, nil},
		{"logs make Stream check Azure", nil, func(m *AzureConnectionAckResourceModel) {
			m.Realtime = types.StringValue("own")
			m.OwnHub = &azureOwnHub{Namespace: "ns-events", Name: "hub-events"}
		}, []apiCall{check}},
		{"an added group is left to the tenant sync", func(m *AzureConnectionAckResourceModel) { m.ManagementGroups = groups("mg-prod") },
			func(m *AzureConnectionAckResourceModel) { m.ManagementGroups = groups("mg-prod", "mg-dev") }, nil},
		{"a removed group is removed", func(m *AzureConnectionAckResourceModel) { m.ManagementGroups = groups("mg-prod", "mg-dev", "mg-old") },
			func(m *AzureConnectionAckResourceModel) { m.ManagementGroups = groups("mg-prod") },
			[]apiCall{ackGetCall, remove("mg-dev", "mg-old")}},
		{"only groups the connection has are removed", func(m *AzureConnectionAckResourceModel) { m.ManagementGroups = groups("mg-prod", "mg-dev", "mg-gone") },
			func(m *AzureConnectionAckResourceModel) { m.ManagementGroups = groups("mg-prod") },
			[]apiCall{ackGetCall, remove("mg-dev")}},
		{"no call when the connection has none of the removed groups", func(m *AzureConnectionAckResourceModel) { m.ManagementGroups = groups("mg-prod", "mg-gone") },
			func(m *AzureConnectionAckResourceModel) { m.ManagementGroups = groups("mg-prod") },
			[]apiCall{ackGetCall}},
		{"excluded subscriptions", nil, func(m *AzureConnectionAckResourceModel) { m.ExcludedSubscriptionIDs = groups(connSubscriptionOne) },
			[]apiCall{ackGetCall, ackGetCall, subscriptions([]interface{}{connSubscriptionOne}, false, []interface{}{connSubscriptionTwo})}},
		{"auto onboard", nil, func(m *AzureConnectionAckResourceModel) { m.AutoOnboard = types.BoolValue(true) },
			[]apiCall{ackGetCall, ackGetCall, subscriptions([]interface{}{connSubscriptionTwo}, true, []interface{}{connSubscriptionTwo})}},
		{"a subscription unticked in the console is scanned again", func(m *AzureConnectionAckResourceModel) {
			m.ExcludedSubscriptionIDs = types.SetValueMust(types.StringType, []attr.Value{})
		}, func(m *AzureConnectionAckResourceModel) {
			m.ExcludedSubscriptionIDs = types.SetValueMust(types.StringType, []attr.Value{})
			m.AutoOnboard = types.BoolValue(true)
		}, []apiCall{ackGetCall, ackGetCall, subscriptions([]interface{}{}, true, []interface{}{connSubscriptionTwo})}},
		{"a subscription waiting with auto onboard off stays unscanned", func(m *AzureConnectionAckResourceModel) {
			m.ExcludedSubscriptionIDs = types.SetValueMust(types.StringType, []attr.Value{})
		}, func(m *AzureConnectionAckResourceModel) { m.ExcludedSubscriptionIDs = groups(connSubscriptionOne) },
			[]apiCall{ackGetCall, ackGetCall, subscriptions([]interface{}{connSubscriptionOne}, false, []interface{}{})}},
		{"an equivalent entra list sends nothing", nil, func(m *AzureConnectionAckResourceModel) {
			m.Entra = &azureEntraModel{Categories: []string{"SignInLogs", "SignInLogs"}, FromOwnHub: types.BoolValue(false)}
		}, nil},
		{"a new own app secret is saved in place", ownApp("old-secret-value"), ownApp(ackClientSecret),
			[]apiCall{secretRotationCall(ackClientSecret)}},
		{"the first secret after an import is saved", func(m *AzureConnectionAckResourceModel) {
			ownApp(ackClientSecret)(m)
			m.OwnAppClientSecret = types.StringNull()
		}, ownApp(ackClientSecret), []apiCall{secretRotationCall(ackClientSecret)}},
		{"everything, in order", func(m *AzureConnectionAckResourceModel) {
			ownApp("old-secret-value")(m)
			m.ManagementGroups = groups("mg-old")
		},
			func(m *AzureConnectionAckResourceModel) {
				m.OwnAppClientSecret = types.StringValue(ackClientSecret)
				m.Entra = nil
				m.ManagementGroups = groups("mg-new")
				m.ExcludedSubscriptionIDs = types.SetValueMust(types.StringType, []attr.Value{})
			},
			[]apiCall{ackGetCall, secretRotationCall(ackClientSecret), check, ackGetCall, subscriptions([]interface{}{}, false, []interface{}{connSubscriptionTwo}),
				remove("mg-old")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api, c := newFakeAPI(t, map[string]fakeResponse{
				"PUT " + ackSecretPath:        {200, `{"end_date":null,"unchanged":false}`},
				"POST " + ackCheckPath:        {200, `{}`},
				"GET " + connPath:             installedGroups("mg-prod", "mg-dev", "mg-old"),
				"PUT " + ackSubscriptionsPath: {200, `{}`},
				"POST " + ackGroupsRemovePath: {200, `{}`},
			})
			r := NewAzureConnectionAckResource()
			s := configured(t, r, c)

			prior, plan := azureAckState(), azureAckState()
			if tc.prior != nil {
				tc.prior(&prior)
				tc.prior(&plan)
			}
			tc.plan(&plan)
			state, diags := doUpdate(t, r, s, prior, plan)
			requireNoDiags(t, diags)

			api.expectCalls(tc.want...)
			var got AzureConnectionAckResourceModel
			getState(t, state, &got)
			if !got.ManagementGroups.Equal(plan.ManagementGroups) || !got.ExcludedSubscriptionIDs.Equal(plan.ExcludedSubscriptionIDs) {
				t.Errorf("state = %+v, want the plan", got)
			}
		})
	}
}

func TestAzureConnectionAckRefusesSubscriptionSettingsForASubscriptionsConnection(t *testing.T) {
	for name, edit := range map[string]func(*AzureConnectionAckResourceModel){
		"excluded":     func(m *AzureConnectionAckResourceModel) { m.ExcludedSubscriptionIDs = stringSet(connSubscriptionOne) },
		"auto onboard": func(m *AzureConnectionAckResourceModel) { m.AutoOnboard = types.BoolValue(false) },
	} {
		t.Run(name, func(t *testing.T) {
			api, c := newFakeAPI(t, map[string]fakeResponse{
				"GET " + connPath: {200, pendingConnection(azureScopeSubscriptions, azureAuthStreamApp, azureStepApprove)},
			})
			r := NewAzureConnectionAckResource()
			s := configured(t, r, c)

			plan := azureAckPlan()
			edit(&plan)
			_, diags := doCreate(t, r, s, plan)

			requireError(t, diags, "covers only the subscriptions it lists", "excluded_subscription_ids and auto_onboard")
			api.expectCalls(ackGetCall)
		})
	}
}

func TestAzureConnectionAckUpdateRefusesSubscriptionSettingsForASubscriptionsConnection(t *testing.T) {
	for name, tc := range map[string]struct {
		edit    func(*AzureConnectionAckResourceModel)
		want    []apiCall
		refused bool
	}{
		"excluded": {func(m *AzureConnectionAckResourceModel) {
			m.ExcludedSubscriptionIDs = stringSet(connSubscriptionOne)
			m.OwnAppClientSecret = types.StringValue(ackClientSecret)
			m.Realtime = types.StringValue("off")
		}, []apiCall{ackGetCall}, true},
		"auto onboard": {func(m *AzureConnectionAckResourceModel) {
			m.AutoOnboard = types.BoolValue(false)
			m.OwnAppClientSecret = types.StringValue(ackClientSecret)
			m.Realtime = types.StringValue("off")
		}, []apiCall{ackGetCall}, true},
		"the defaults with a new secret and other logs": {func(m *AzureConnectionAckResourceModel) {
			m.OwnAppClientSecret = types.StringValue(ackClientSecret)
			m.Realtime = types.StringValue("off")
		}, []apiCall{secretRotationCall(ackClientSecret), {Method: http.MethodPost, URI: ackCheckPath}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			api, c := newFakeAPI(t, map[string]fakeResponse{
				"GET " + connPath:             {200, connectionJSON(azureScopeSubscriptions, azureAuthOwnApp, azureStepDone, true)},
				"PUT " + ackSecretPath:        {200, `{"end_date":null,"unchanged":false}`},
				"POST " + ackCheckPath:        {200, `{}`},
				"PUT " + ackSubscriptionsPath: {409, `{"error":"A Subscriptions connection adds subscriptions with their install."}`},
			})
			r := NewAzureConnectionAckResource()
			s := configured(t, r, c)

			prior := subscriptionsAckPlan()
			prior.Bound, prior.SetupStep = types.BoolValue(true), types.StringValue("done")
			prior.OwnAppClientID, prior.OwnAppClientSecret = types.StringValue(ackClientID), types.StringValue("old-secret-value")
			plan := prior
			tc.edit(&plan)
			_, diags := doUpdate(t, r, s, prior, plan)

			if tc.refused {
				requireError(t, diags, "Unable to update the Azure connection", "covers only the subscriptions it lists",
					"excluded_subscription_ids and auto_onboard")
			} else {
				requireNoDiags(t, diags)
			}
			api.expectCalls(tc.want...)
		})
	}
}

func TestAzureConnectionAckUpdateTakesTheOwnAppClientIDInAnotherCase(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	prior, plan := azureAckState(), azureAckState()
	prior.OwnAppClientID, prior.OwnAppClientSecret = types.StringValue(ackClientID), types.StringValue(ackClientSecret)
	plan.OwnAppClientID, plan.OwnAppClientSecret = types.StringValue(strings.ToUpper(ackClientID)), types.StringValue(ackClientSecret)
	state, diags := doUpdate(t, r, s, prior, plan)
	requireNoDiags(t, diags)

	api.expectCalls()
	var got AzureConnectionAckResourceModel
	getState(t, state, &got)
	if got.OwnAppClientID.ValueString() != strings.ToUpper(ackClientID) {
		t.Errorf("own_app_client_id = %q, want the configured case", got.OwnAppClientID.ValueString())
	}
}

func TestAzureConnectionAckUpdateRefusesAnOwnAppKnownOnlyAtApply(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	prior, plan := azureAckState(), azureAckState()
	prior.OwnAppClientID, prior.OwnAppClientSecret = types.StringValue(ackClientID), types.StringValue("old-secret-value")
	plan.OwnAppClientID, plan.OwnAppClientSecret = types.StringValue("99999999-8888-7777-6666-555555555555"), types.StringValue(ackClientSecret)
	_, diags := doUpdate(t, r, s, prior, plan)

	requireError(t, diags, "The own app can't change after the connection is bound")
	api.expectCalls()
}

func TestAzureConnectionAckUpdateWaitsWhileStreamSyncsTheTenant(t *testing.T) {
	fastPolls(t)
	syncing := fakeResponse{409, `{"error":"Stream is syncing this tenant. Try again in a minute."}`}
	api, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: installedGroups("mg-prod", "mg-old")})
	api.queue("PUT "+ackSubscriptionsPath, syncing, fakeResponse{502, `Bad Gateway`}, fakeResponse{200, `{}`})
	api.queue("POST "+ackGroupsRemovePath, syncing, fakeResponse{200, `{}`})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	prior, plan := azureAckState(), azureAckState()
	prior.ManagementGroups = stringSet("mg-prod", "mg-old")
	plan.ManagementGroups = stringSet("mg-prod")
	plan.AutoOnboard = types.BoolValue(true)
	_, diags := doUpdate(t, r, s, prior, plan)
	requireNoDiags(t, diags)

	put := apiCall{Method: http.MethodPut, URI: ackSubscriptionsPath, AnyBody: true}
	post := apiCall{Method: http.MethodPost, URI: ackGroupsRemovePath, AnyBody: true}
	api.expectCalls(ackGetCall, ackGetCall, put, put, put, post, post)
}

func TestAzureConnectionAckUpdateReplacingEveryGroupSyncsTheAddedOnesFirst(t *testing.T) {
	remove := apiCall{Method: http.MethodPost, URI: ackGroupsRemovePath, Body: map[string]interface{}{"management_groups": []interface{}{"mg-old"}}}
	check := apiCall{Method: http.MethodPost, URI: ackCheckPath}
	cases := []struct {
		name   string
		prior  []string
		plan   []string
		listed []fakeResponse
		want   []apiCall
	}{
		{"the only group is replaced", []string{"mg-old"}, []string{"mg-new"},
			[]fakeResponse{installedGroups("mg-old"), installedGroups("mg-old", "mg-new")}, []apiCall{ackGetCall, check, ackGetCall, remove}},
		{"another group stays", []string{"mg-old", "mg-prod"}, []string{"mg-prod", "mg-new"},
			[]fakeResponse{installedGroups("mg-old", "mg-prod")}, []apiCall{ackGetCall, remove}},
		{"no group is added", []string{"mg-old"}, nil,
			[]fakeResponse{installedGroups("mg-old")}, []apiCall{ackGetCall, remove}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api, c := newFakeAPI(t, map[string]fakeResponse{
				"POST " + ackCheckPath:        {200, `{}`},
				"POST " + ackGroupsRemovePath: {200, `{}`},
			})
			api.queue("GET "+connPath, tc.listed...)
			r := NewAzureConnectionAckResource()
			s := configured(t, r, c)

			prior, plan := azureAckState(), azureAckState()
			prior.ManagementGroups = stringSet(tc.prior...)
			plan.ManagementGroups = stringSet(tc.plan...)
			_, diags := doUpdate(t, r, s, prior, plan)
			requireNoDiags(t, diags)
			api.expectCalls(tc.want...)
		})
	}
}

func TestAzureConnectionAckUpdateReplacingEveryGroupWaitsUntilStreamListsAnAddedOne(t *testing.T) {
	fastPolls(t)
	api, c := newFakeAPI(t, map[string]fakeResponse{
		"POST " + ackCheckPath:        {200, `{}`},
		"POST " + ackGroupsRemovePath: {200, `{}`},
	})
	api.queue("GET "+connPath, installedGroups("mg-old"), installedGroups("mg-old"), installedGroups("mg-old"), installedGroups("mg-old", "mg-new"))
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	prior, plan := azureAckState(), azureAckState()
	prior.ManagementGroups = stringSet("mg-old")
	plan.ManagementGroups = stringSet("mg-new")
	_, diags := doUpdate(t, r, s, prior, plan)
	requireNoDiags(t, diags)

	check := apiCall{Method: http.MethodPost, URI: ackCheckPath}
	remove := apiCall{Method: http.MethodPost, URI: ackGroupsRemovePath, Body: map[string]interface{}{"management_groups": []interface{}{"mg-old"}}}
	api.expectCalls(ackGetCall, check, ackGetCall, check, ackGetCall, check, ackGetCall, remove)
}

func TestAzureConnectionAckUpdateReplacingEveryGroupGivesUpWhenStreamNeverListsAnAddedOne(t *testing.T) {
	fastPolls(t)
	was := azureGroupPropagation
	azureGroupPropagation = 30 * time.Millisecond
	t.Cleanup(func() { azureGroupPropagation = was })
	api, c := newFakeAPI(t, map[string]fakeResponse{
		"GET " + connPath:      installedGroups("mg-old"),
		"POST " + ackCheckPath: {200, `{}`},
	})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	prior, plan := azureAckState(), azureAckState()
	prior.ManagementGroups = stringSet("mg-old")
	plan.ManagementGroups = stringSet("mg-new")
	_, diags := doUpdate(t, r, s, prior, plan)

	requireError(t, diags, "timed out waiting for Stream Security to list the added management groups mg-new", "needs a subscription")
	for _, call := range api.recorded() {
		if call.URI == ackGroupsRemovePath {
			t.Fatalf("calls = %v, want no group removed", api.recorded())
		}
	}
}

func TestAzureConnectionAckUpdateMatchesManagementGroupsInAnyCase(t *testing.T) {
	t.Run("the same groups in another case remove none", func(t *testing.T) {
		api, c := newFakeAPI(t, map[string]fakeResponse{})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		prior, plan := azureAckState(), azureAckState()
		prior.ManagementGroups = stringSet("Contoso-Prod", "Contoso-Dev")
		plan.ManagementGroups = stringSet("contoso-prod", "Contoso-Dev")
		_, diags := doUpdate(t, r, s, prior, plan)
		requireNoDiags(t, diags)
		api.expectCalls()
	})

	t.Run("a removed group is sent as Stream Security lists it", func(t *testing.T) {
		api, c := newFakeAPI(t, map[string]fakeResponse{
			"GET " + connPath:             installedGroups("Contoso-Prod", "Contoso-Dev"),
			"POST " + ackGroupsRemovePath: {200, `{}`},
		})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		prior, plan := azureAckState(), azureAckState()
		prior.ManagementGroups = stringSet("contoso-prod", "contoso-dev")
		plan.ManagementGroups = stringSet("CONTOSO-PROD")
		_, diags := doUpdate(t, r, s, prior, plan)
		requireNoDiags(t, diags)
		api.expectCalls(ackGetCall, apiCall{Method: http.MethodPost, URI: ackGroupsRemovePath,
			Body: map[string]interface{}{"management_groups": []interface{}{"Contoso-Dev"}}})
	})
}

func TestAzureConnectionAckUpdateWithoutManagementGroupsRemovesNone(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	prior, plan := azureAckState(), azureAckState()
	prior.ManagementGroups = stringSet("mg-prod", "mg-dev")
	plan.ManagementGroups = types.SetNull(types.StringType)
	_, diags := doUpdate(t, r, s, prior, plan)
	requireNoDiags(t, diags)
	api.expectCalls()
}

func TestAzureConnectionAckUpdateDoesNotRetryARefusal(t *testing.T) {
	fastPolls(t)
	api, c := newFakeAPI(t, map[string]fakeResponse{
		"GET " + connPath:             installedGroups("mg-prod"),
		"PUT " + ackSubscriptionsPath: {409, `{"error":"A Subscriptions connection adds subscriptions with their install."}`},
	})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	prior, plan := azureAckState(), azureAckState()
	plan.AutoOnboard = types.BoolValue(true)
	_, diags := doUpdate(t, r, s, prior, plan)

	requireError(t, diags, "A Subscriptions connection adds subscriptions with their install.")
	api.expectCalls(ackGetCall, ackGetCall, apiCall{Method: http.MethodPut, URI: ackSubscriptionsPath, AnyBody: true})
}

func TestRetryAzureGivesUpWithTheLastErrorAtTheDeadline(t *testing.T) {
	fastPolls(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	syncing := &client.APIError{Method: http.MethodPut, Path: ackSubscriptionsPath, StatusCode: http.StatusConflict,
		Detail: "Stream is syncing this tenant. Try again in a minute."}
	calls := 0
	err := retryAzure(ctx, func() error {
		calls++
		return syncing
	})
	if err != error(syncing) || calls < 2 {
		t.Fatalf("err = %v after %d calls, want the syncing answer after several", err, calls)
	}
}

func TestAzureConnectionAckUpdateWaitsForAzureToKnowANewSecret(t *testing.T) {
	fastPolls(t)
	refused := fakeResponse{400, `{"error":"Azure didn’t accept this secret for app 22222222…. Nothing was saved. Check it’s a current secret of this app."}`}
	api, c := newFakeAPI(t, map[string]fakeResponse{})
	api.queue("PUT "+ackSecretPath, refused, refused, fakeResponse{200, `{"end_date":null,"unchanged":false}`})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	prior, plan := azureAckState(), azureAckState()
	prior.OwnAppClientID, prior.OwnAppClientSecret = types.StringValue(ackClientID), types.StringValue("old-secret-value")
	plan.OwnAppClientID, plan.OwnAppClientSecret = types.StringValue(ackClientID), types.StringValue(ackClientSecret)
	_, diags := doUpdate(t, r, s, prior, plan)
	requireNoDiags(t, diags)

	api.expectCalls(secretRotationCall(ackClientSecret), secretRotationCall(ackClientSecret), secretRotationCall(ackClientSecret))
}

func TestAzureConnectionAckUpdateGivesUpOnASecretAzureNeverAccepts(t *testing.T) {
	fastPolls(t)
	was := azureSecretPropagation
	azureSecretPropagation = 30 * time.Millisecond
	t.Cleanup(func() { azureSecretPropagation = was })
	_, c := newFakeAPI(t, map[string]fakeResponse{
		"PUT " + ackSecretPath: {400, `{"error":"Azure didn’t accept this secret for app 22222222…. Nothing was saved."}`},
	})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	prior, plan := azureAckState(), azureAckState()
	prior.OwnAppClientID, prior.OwnAppClientSecret = types.StringValue(ackClientID), types.StringValue("old-secret-value")
	plan.OwnAppClientID, plan.OwnAppClientSecret = types.StringValue(ackClientID), types.StringValue(ackClientSecret)
	_, diags := doUpdate(t, r, s, prior, plan)

	requireError(t, diags, "saving the own app's secret", "Azure didn’t accept this secret")
}

func TestRetriableAzureErrors(t *testing.T) {
	apiError := func(status int, detail string) error {
		return &client.APIError{Method: http.MethodPut, Path: ackSubscriptionsPath, StatusCode: status, Detail: detail}
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	cases := []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{"syncing", context.Background(), apiError(409, "Stream is syncing this tenant. Try again in a minute."), true},
		{"another conflict", context.Background(), apiError(409, "This connection isn’t installed yet."), false},
		{"bad gateway", context.Background(), apiError(502, ""), true},
		{"unavailable", context.Background(), apiError(503, ""), true},
		{"gateway timeout", context.Background(), apiError(504, ""), true},
		{"server error", context.Background(), apiError(500, "boom"), false},
		{"refused", context.Background(), apiError(400, "bad"), false},
		{"secret Azure doesn't know yet", context.Background(), apiError(400, "Azure didn’t accept this secret for app 22222222…."), true},
		{"Stream couldn't check the secret", context.Background(), apiError(400, "Stream couldn’t check the secret. Nothing was saved. Try again in a minute."), true},
		{"transport", context.Background(), &url.Error{Op: "Put", URL: "https://api.example", Err: io.ErrUnexpectedEOF}, true},
		{"transport after the deadline", cancelled, &url.Error{Op: "Put", URL: "https://api.example", Err: context.Canceled}, false},
		{"decoding", context.Background(), fmt.Errorf("decoding the PUT answer: %w", io.ErrUnexpectedEOF), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := retriable(tc.ctx, tc.err); got != tc.want {
				t.Errorf("retriable(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestAzureConnectionAckUpdateFailureIsAnError(t *testing.T) {
	_, c := newFakeAPI(t, map[string]fakeResponse{
		"GET " + connPath:             installedGroups("mg-prod"),
		"POST " + ackGroupsRemovePath: {400, `{"error":"Keep at least one group. To remove them all, remove the tenant."}`},
	})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	prior, plan := azureAckState(), azureAckState()
	prior.ManagementGroups = stringSet("mg-prod")
	plan.ManagementGroups = types.SetValueMust(types.StringType, []attr.Value{})
	_, diags := doUpdate(t, r, s, prior, plan)

	requireError(t, diags, "removing management groups mg-prod", "400", "Keep at least one group")
}

func TestAzureConnectionAckRead(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: doneConnection("tenant")})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	prior := azureAckState()
	prior.SetupStep = types.StringValue(azureStepScan)
	state, diags := doRead(t, r, s, prior)
	requireNoDiags(t, diags)

	api.expectCalls(ackGetCall)
	requireBoundState(t, state, "done")
}

func TestAzureConnectionAckReadOfAGoneConnectionRemovesIt(t *testing.T) {
	_, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {404, `{"error":"No such Azure tenant connection."}`}})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	state, diags := doRead(t, r, s, azureAckState())
	requireNoDiags(t, diags)

	if !state.Raw.IsNull() {
		t.Errorf("state = %v, want it removed", state.Raw)
	}
}

func TestAzureConnectionAckImport(t *testing.T) {
	t.Run("management groups with the own app", func(t *testing.T) {
		api, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {200, importedAccountJSON("management_groups", azureAuthOwnApp)}})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		state, diags := importAndRead(t, r, s, connID)
		requireNoDiags(t, diags)

		api.expectCalls(ackGetCall)
		var got AzureConnectionAckResourceModel
		getState(t, state, &got)
		if got.ConnectionID.ValueString() != connID || got.OwnAppClientID.ValueString() != ackClientID || !got.OwnAppClientSecret.IsNull() ||
			!got.ManagementGroups.Equal(stringSet("mg-prod", "mg-dev")) || !got.ExcludedSubscriptionIDs.Equal(stringSet(connSubscriptionTwo)) ||
			got.AutoOnboard.ValueBool() || !got.Bound.ValueBool() || got.SetupStep.ValueString() != "done" {
			t.Errorf("state = %+v", got)
		}
		if got.Realtime.ValueString() != "own" || got.OwnHub == nil || got.OwnHub.Name != "hub-events" || got.Entra == nil ||
			len(got.Entra.Categories) != 3 || !got.Entra.FromOwnHub.ValueBool() {
			t.Errorf("logs = %s %+v %+v, want them read from the connection's access", got.Realtime, got.OwnHub, got.Entra)
		}

		for _, groups := range []types.Set{types.SetNull(types.StringType), stringSet("mg-dev", "mg-prod")} {
			plan := got
			plan.ManagementGroups = groups
			_, diags := doUpdate(t, r, s, got, plan)
			requireNoDiags(t, diags)
		}
		api.expectCalls(ackGetCall)
	})

	t.Run("subscriptions with Stream's app", func(t *testing.T) {
		_, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {200, importedAccountJSON(azureScopeSubscriptions, azureAuthStreamApp)}})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		state, diags := importAndRead(t, r, s, connID)
		requireNoDiags(t, diags)

		var got AzureConnectionAckResourceModel
		getState(t, state, &got)
		if !got.OwnAppClientID.IsNull() || !got.ManagementGroups.Equal(stringSet()) || !got.ExcludedSubscriptionIDs.Equal(stringSet()) ||
			!got.AutoOnboard.ValueBool() {
			t.Errorf("state = %+v, want the defaults a subscriptions connection plans", got)
		}
	})

	t.Run("unfinished connection", func(t *testing.T) {
		_, c := newFakeAPI(t, map[string]fakeResponse{"GET " + connPath: {200, connectionJSON("tenant", azureAuthStreamApp, azureStepScan, true)}})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		_, diags := importAndRead(t, r, s, connID)

		requireError(t, diags, "isn't finished yet", `"scan"`, "create streamsec_azure_connection_ack")
	})
}

func TestAzureConnectionAckDeleteCallsNothing(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{})
	r := NewAzureConnectionAckResource()
	s := configured(t, r, c)

	requireNoDiags(t, doDelete(t, r, s, azureAckState()))

	api.expectCalls()
}

func ackAttrs(t *testing.T, schema *tfprotov6.Schema, bound bool, overrides map[string]tftypes.Value) map[string]tftypes.Value {
	t.Helper()
	attrs := map[string]tftypes.Value{}
	for name, typ := range schema.ValueType().(tftypes.Object).AttributeTypes {
		attrs[name] = tftypes.NewValue(typ, nil)
	}
	attrs["connection_id"] = str(connID)
	attrs["realtime"] = str("stream")
	attrs["excluded_subscription_ids"] = strSet()
	attrs["auto_onboard"] = tftypes.NewValue(tftypes.Bool, true)
	attrs["bound"] = tftypes.NewValue(tftypes.Bool, bound)
	attrs["setup_step"] = str("done")
	for name, value := range overrides {
		attrs[name] = value
	}
	return attrs
}

func TestAzureConnectionAckPlan(t *testing.T) {
	server, resp := protocolServer(t)
	schema := resp.ResourceSchemas["streamsec_azure_connection_ack"]
	ownApp := func(clientID, secret string) map[string]tftypes.Value {
		return map[string]tftypes.Value{"own_app_client_id": str(clientID), "own_app_client_secret": str(secret)}
	}

	cases := []struct {
		name        string
		bound       bool
		prior, next map[string]tftypes.Value
		wantReplace []string
		wantError   string
	}{
		{"connection", true, nil, map[string]tftypes.Value{"connection_id": str("other")}, []string{"connection_id"}, ""},
		{"own app secret after the bind", true, ownApp(ackClientID, ackClientSecret), ownApp(ackClientID, "another-secret"), nil, ""},
		{"own app client id after the bind", true, ownApp(ackClientID, ackClientSecret), ownApp(connAppID, ackClientSecret),
			nil, "can't change after the connection is bound"},
		{"own app client id in another case after the bind", true, ownApp(ackClientID, ackClientSecret),
			ownApp(strings.ToUpper(ackClientID), ackClientSecret), nil, ""},
		{"own app added after the bind", true, nil, ownApp(ackClientID, ackClientSecret), nil, "can't change after the connection is bound"},
		{"own app dropped after the bind", true, ownApp(ackClientID, ackClientSecret), map[string]tftypes.Value{
			"own_app_client_id": nullStr, "own_app_client_secret": nullStr}, nil, "can't change after the connection is bound"},
		{"replacement connection with another own app", true, ownApp(ackClientID, ackClientSecret), map[string]tftypes.Value{
			"connection_id": str("other"), "own_app_client_id": str(connAppID), "own_app_client_secret": str("another-secret")},
			[]string{"connection_id"}, ""},
		{"own app client id not known yet", true, ownApp(ackClientID, ackClientSecret), map[string]tftypes.Value{
			"own_app_client_id": tftypes.NewValue(tftypes.String, tftypes.UnknownValue)}, nil, ""},
		{"logs", true, nil, map[string]tftypes.Value{"realtime": str("off")}, nil, ""},
		{"groups", true, nil, map[string]tftypes.Value{"management_groups": strSet("mg-prod")}, nil, ""},
		{"subscriptions", true, nil, map[string]tftypes.Value{"excluded_subscription_ids": strSet(connSubscriptionOne)}, nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prior := ackAttrs(t, schema, tc.bound, tc.prior)
			next := ackAttrs(t, schema, tc.bound, tc.prior)
			for name, value := range tc.next {
				next[name] = value
			}
			out := planChange(t, server, "streamsec_azure_connection_ack", schema, prior, next)

			if tc.wantError != "" {
				if errs := protocolErrors(out.Diagnostics); !strings.Contains(errs, tc.wantError) {
					t.Fatalf("errors = %q, want %q", errs, tc.wantError)
				}
				return
			}
			requireNoProtocolErrors(t, out.Diagnostics)
			requireReplaced(t, out, tc.wantReplace...)
		})
	}
}

func TestAzureConnectionImportRefusesAnIDThatIsNotAConnectionID(t *testing.T) {
	for _, r := range []resource.Resource{NewAzureConnectionResource(), NewAzureConnectionAckResource()} {
		for _, id := range []string{"..", ".", "", "6750A1B2C3D4E5F6A7B8C9D0", connID + "/own-app"} {
			t.Run(fmt.Sprintf("%T %q", r, id), func(t *testing.T) {
				api, c := newFakeAPI(t, map[string]fakeResponse{})
				s := configured(t, r, c)
				imported := &resource.ImportStateResponse{State: nullState(s)}
				r.(resource.ResourceWithImportState).ImportState(context.Background(), resource.ImportStateRequest{ID: id}, imported)

				requireError(t, imported.Diagnostics, "Invalid import ID", "24 lowercase hexadecimal characters")
				api.expectCalls()
			})
		}
	}
}

func TestAzureConnectionAckConfigValidation(t *testing.T) {
	server, resp := protocolServer(t)
	schema := resp.ResourceSchemas["streamsec_azure_connection_ack"]

	cases := []struct {
		name      string
		attrs     map[string]tftypes.Value
		wantError string
	}{
		{"Stream's app", nil, ""},
		{"own app", map[string]tftypes.Value{"own_app_client_id": str(ackClientID), "own_app_client_secret": str(ackClientSecret)}, ""},
		{"client id without its secret", map[string]tftypes.Value{"own_app_client_id": str(ackClientID)}, "own_app_client_id"},
		{"secret without its client id", map[string]tftypes.Value{"own_app_client_secret": str(ackClientSecret)}, "own_app_client_secret"},
		{"client id not a GUID", map[string]tftypes.Value{"own_app_client_id": str("my-app"), "own_app_client_secret": str(ackClientSecret)},
			"own_app_client_id"},
		{"own realtime needs own_hub", map[string]tftypes.Value{"realtime": str("own")}, "own_hub"},
		{"empty own app secret", map[string]tftypes.Value{"own_app_client_id": str(ackClientID), "own_app_client_secret": str("")}, "own_app_client_secret"},
		{"empty management group", map[string]tftypes.Value{"management_groups": strSet("")}, "management_groups"},
		{"excluded subscription in uppercase", map[string]tftypes.Value{"excluded_subscription_ids": strSet("ABCDEF00-1111-2222-3333-444444444444")},
			"excluded_subscription_ids"},
		{"connection id a dot segment", map[string]tftypes.Value{"connection_id": str("..")}, "connection_id"},
		{"connection id not an id", map[string]tftypes.Value{"connection_id": str("main-tenant")}, "connection_id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			attrs := ackAttrs(t, schema, false, tc.attrs)
			attrs["bound"] = tftypes.NewValue(tftypes.Bool, nil)
			attrs["setup_step"] = nullStr
			out, err := server.ValidateResourceConfig(context.Background(), &tfprotov6.ValidateResourceConfigRequest{
				TypeName: "streamsec_azure_connection_ack",
				Config:   objectValue(t, schema, attrs),
			})
			if err != nil {
				t.Fatalf("ValidateResourceConfig: %s", err)
			}
			requireProtocolErrorOn(t, out.Diagnostics, tc.wantError)
		})
	}
}

func createLogged(t *testing.T, r resource.Resource, s rschema.Schema, plan interface{}) (diag.Diagnostics, string) {
	t.Helper()
	var logs bytes.Buffer
	ctx := tflogtest.RootLogger(context.Background(), &logs)
	p := planOf(t, s, plan)
	resp := &resource.CreateResponse{State: nullState(s)}
	r.Create(ctx, resource.CreateRequest{Plan: p, Config: tfsdk.Config{Schema: s, Raw: p.Raw}}, resp)
	return resp.Diagnostics, logs.String()
}

func updateLogged(t *testing.T, r resource.Resource, s rschema.Schema, prior, plan interface{}) (diag.Diagnostics, string) {
	t.Helper()
	var logs bytes.Buffer
	ctx := tflogtest.RootLogger(context.Background(), &logs)
	state := stateOf(t, s, prior)
	p := planOf(t, s, plan)
	resp := &resource.UpdateResponse{State: state}
	r.Update(ctx, resource.UpdateRequest{Plan: p, State: state, Config: tfsdk.Config{Schema: s, Raw: p.Raw}}, resp)
	return resp.Diagnostics, logs.String()
}

const escapedSecret = "Qx\"8\\é~😀-secret-value"

func requireNoSecretPart(t *testing.T, text, part string) {
	t.Helper()
	if strings.Contains(text, part) {
		t.Errorf("the error or the log holds part of the secret, %q: %q", part, text)
	}
}

func requireNoSecrets(t *testing.T, where, text string) {
	t.Helper()
	for _, secret := range []string{ackClientSecret, connToken, connCollectorToken} {
		if strings.Contains(text, secret) {
			t.Errorf("%s holds a secret: %q", where, text)
		}
	}
}

func TestAzureConnectionSecretsStayOutOfLogsAndErrors(t *testing.T) {
	t.Run("connection create with the collector", func(t *testing.T) {
		_, c := newFakeAPI(t, map[string]fakeResponse{
			"POST /api/accounts/azure-tenants/": {200, connectionJSON("tenant", azureAuthStreamApp, azureStepApprove, false)},
			"GET " + connCollectorPath:          {200, `{"token":"` + connCollectorToken + `"}`},
		})
		r := NewAzureConnectionResource()
		s := configured(t, r, c)

		diags, logs := createLogged(t, r, s, connectionPlan(true))
		requireNoDiags(t, diags)

		if !strings.Contains(logs, connCollectorPath) {
			t.Fatalf("no REST call was logged: %q", logs)
		}
		requireNoSecrets(t, "the log", logs)
	})

	t.Run("ack create with the own app", func(t *testing.T) {
		fastPolls(t)
		_, c := newFakeAPI(t, map[string]fakeResponse{
			"GET " + connPath:         {200, pendingConnection("tenant", azureAuthOwnApp, azureStepApprove)},
			"PUT " + ackSignInPath:    {200, pendingConnection("tenant", azureAuthOwnApp, azureStepApprove)},
			"POST " + ackOwnAppPath:   {200, pendingConnection("tenant", azureAuthOwnApp, azureStepAccess)},
			"PUT " + ackLogsPath:      {200, pendingConnection("tenant", azureAuthOwnApp, azureStepInstall)},
			"POST " + ackVerifyPath:   boundAnswer("tenant"),
			"PUT " + ackSelectionPath: doneConnection("tenant"),
		})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		diags, logs := createLogged(t, r, s, ownAppPlan())
		requireNoDiags(t, diags)

		if !strings.Contains(logs, ackOwnAppPath) {
			t.Fatalf("no REST call was logged: %q", logs)
		}
		requireNoSecrets(t, "the log", logs)
	})

	t.Run("own app refused with the secret echoed", func(t *testing.T) {
		_, c := newFakeAPI(t, map[string]fakeResponse{
			"GET " + connPath:      {200, pendingConnection("tenant", azureAuthOwnApp, azureStepApprove)},
			"PUT " + ackSignInPath: {200, pendingConnection("tenant", azureAuthOwnApp, azureStepApprove)},
			"POST " + ackOwnAppPath: {422, `{"detail":[{"type":"string_too_long","loc":["body","client_secret"],` +
				`"msg":"Value is not a client secret","input":"` + ackClientSecret + `"}]}`},
		})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		diags, logs := createLogged(t, r, s, ownAppPlan())

		requireError(t, diags, "checking the own app's sign-in", "422", "Value is not a client secret", "(redacted)")
		requireNoSecrets(t, "the error", diagsText(diags))
		requireNoSecrets(t, "the log", logs)
	})

	t.Run("own app secret rotation refused with the secret echoed", func(t *testing.T) {
		_, c := newFakeAPI(t, map[string]fakeResponse{
			"PUT " + ackSecretPath: {400, `{"detail":"Azure refused the client secret ` + ackClientSecret + `"}`},
		})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		prior, plan := azureAckState(), azureAckState()
		prior.OwnAppClientID, prior.OwnAppClientSecret = types.StringValue(ackClientID), types.StringValue("old-secret-value")
		plan.OwnAppClientID, plan.OwnAppClientSecret = types.StringValue(ackClientID), types.StringValue(ackClientSecret)
		diags, logs := updateLogged(t, r, s, prior, plan)

		requireError(t, diags, "saving the own app's secret", "Azure refused the client secret", "(redacted)")
		requireNoSecrets(t, "the error", diagsText(diags))
		requireNoSecrets(t, "the log", logs)
	})

	t.Run("own app refused with the secret where the error is cut", func(t *testing.T) {
		_, c := newFakeAPI(t, map[string]fakeResponse{
			"GET " + connPath:       {200, pendingConnection("tenant", azureAuthOwnApp, azureStepApprove)},
			"PUT " + ackSignInPath:  {200, pendingConnection("tenant", azureAuthOwnApp, azureStepApprove)},
			"POST " + ackOwnAppPath: {400, `{"detail":"` + strings.Repeat("x", 500) + ` ` + ackClientSecret + `"}`},
		})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		diags, logs := createLogged(t, r, s, ownAppPlan())

		requireError(t, diags, "checking the own app's sign-in", "400")
		requireNoSecretPart(t, diagsText(diags)+logs, ackClientSecret[:8])
	})

	t.Run("own app refused with the secret JSON-escaped", func(t *testing.T) {
		_, c := newFakeAPI(t, map[string]fakeResponse{
			"GET " + connPath:      {200, pendingConnection("tenant", azureAuthOwnApp, azureStepApprove)},
			"PUT " + ackSignInPath: {200, pendingConnection("tenant", azureAuthOwnApp, azureStepApprove)},
			"POST " + ackOwnAppPath: {422, `{"detail":[{"loc":["body","client_secret"],"msg":"Value is not a client secret",` +
				`"input":"Qx\"8\\\u00e9~\ud83d\ude00-secret-value"}]}`},
		})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		plan := ownAppPlan()
		plan.OwnAppClientSecret = types.StringValue(escapedSecret)
		diags, logs := createLogged(t, r, s, plan)

		requireError(t, diags, "Value is not a client secret", "(redacted)")
		requireNoSecretPart(t, diagsText(diags)+logs, "-secret-value")
	})

	t.Run("own app secret rotation refused with the secret JSON-escaped", func(t *testing.T) {
		_, c := newFakeAPI(t, map[string]fakeResponse{
			"PUT " + ackSecretPath: {422, `{"detail":[{"loc":["body","client_secret"],"msg":"Value is not a client secret",` +
				`"input":"Qx\"8\\\u00e9~\ud83d\ude00-secret-value"}]}`},
		})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		prior, plan := azureAckState(), azureAckState()
		prior.OwnAppClientID, prior.OwnAppClientSecret = types.StringValue(ackClientID), types.StringValue("old-secret-value")
		plan.OwnAppClientID, plan.OwnAppClientSecret = types.StringValue(ackClientID), types.StringValue(escapedSecret)
		diags, logs := updateLogged(t, r, s, prior, plan)

		requireError(t, diags, "saving the own app's secret", "client_secret", "(redacted)")
		requireNoSecretPart(t, diagsText(diags)+logs, "-secret-value")
	})

	t.Run("own app secret refused on a resume with the secret echoed", func(t *testing.T) {
		_, c := newFakeAPI(t, map[string]fakeResponse{
			"GET " + connPath:      {200, ownAppAccount("done", ackClientID, "")},
			"PUT " + ackSecretPath: {400, `{"detail":"Azure refused the client secret ` + ackClientSecret + `"}`},
		})
		r := NewAzureConnectionAckResource()
		s := configured(t, r, c)

		diags, logs := createLogged(t, r, s, ownAppPlan())

		requireError(t, diags, "saving the own app's secret", "Azure refused the client secret", "(redacted)")
		requireNoSecrets(t, "the error", diagsText(diags))
		requireNoSecrets(t, "the log", logs)
	})

	t.Run("collector refused", func(t *testing.T) {
		_, c := newFakeAPI(t, map[string]fakeResponse{
			"POST /api/accounts/azure-tenants/": {200, connectionJSON("tenant", azureAuthStreamApp, azureStepApprove, false)},
			"GET " + connCollectorPath:          {500, `{"error":"boom"}`},
		})
		r := NewAzureConnectionResource()
		s := configured(t, r, c)

		diags, logs := createLogged(t, r, s, connectionPlan(true))

		requireError(t, diags, "events token", "boom")
		requireNoSecrets(t, "the error", diagsText(diags))
		requireNoSecrets(t, "the log", logs)
	})
}
