package provider

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const accessAckPath = "/api/accounts/accounts/hub-1/scanner-access-terraform-acknowledge"

func accessAckModel() AWSScannerAccessAckResourceModel {
	return AWSScannerAccessAckResourceModel{
		HubAccountID:        types.StringValue("hub-1"),
		SpokeCloudAccountID: types.StringValue("444455556666"),
		DataStoreTypes:      types.SetNull(types.StringType),
	}
}

func accessAckDataModel(scan bool, storeTypes ...string) AWSScannerAccessAckResourceModel {
	model := accessAckModel()
	model.ScanDataStores = types.BoolValue(scan)
	if storeTypes != nil {
		values := make([]attr.Value, len(storeTypes))
		for i, t := range storeTypes {
			values[i] = types.StringValue(t)
		}
		model.DataStoreTypes = types.SetValueMust(types.StringType, values)
	}
	return model
}

func TestScannerAccessAckCreateAcknowledgesDeployed(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + accessAckPath: {200, `{"status":"deployed","spoke_account_id":"444455556666"}`}})
	r := NewAWSScannerAccessAckResource()
	s := configured(t, r, c)

	state, diags := doCreate(t, r, s, accessAckModel())
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: accessAckPath, Body: map[string]interface{}{
		"spoke_cloud_account_id": "444455556666", "status": "deployed",
	}})
	var got AWSScannerAccessAckResourceModel
	getState(t, state, &got)
	if !reflect.DeepEqual(got, accessAckModel()) {
		t.Errorf("state = %+v", got)
	}
}

func TestScannerAccessAckSendsTheDataRoleAndTypesSorted(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + accessAckPath: {200, `{}`}})
	r := NewAWSScannerAccessAckResource()
	s := configured(t, r, c)
	model := accessAckDataModel(true, "s3", "rds")

	state, diags := doCreate(t, r, s, model)
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: accessAckPath, Body: map[string]interface{}{
		"spoke_cloud_account_id": "444455556666", "status": "deployed", "scan_data_stores": true, "data_store_types": []string{"rds", "s3"},
	}})
	var got AWSScannerAccessAckResourceModel
	getState(t, state, &got)
	if !reflect.DeepEqual(got, model) {
		t.Errorf("state = %+v", got)
	}
}

// Stream Security grants only the types an ack lists, so unset must send all three.
func TestScannerAccessAckDataRoleWithoutTypesSendsAllThree(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + accessAckPath: {200, `{}`}})
	r := NewAWSScannerAccessAckResource()
	s := configured(t, r, c)

	_, diags := doCreate(t, r, s, accessAckDataModel(true))
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: accessAckPath, Body: map[string]interface{}{
		"spoke_cloud_account_id": "444455556666", "status": "deployed", "scan_data_stores": true,
		"data_store_types": []string{"dynamodb", "rds", "s3"},
	}})
}

func TestScannerAccessAckDataRoleOffSendsNoTypes(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + accessAckPath: {200, `{}`}})
	r := NewAWSScannerAccessAckResource()
	s := configured(t, r, c)

	_, diags := doCreate(t, r, s, accessAckDataModel(false))
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: accessAckPath, Body: map[string]interface{}{
		"spoke_cloud_account_id": "444455556666", "status": "deployed", "scan_data_stores": false,
	}})
}

func TestScannerAccessAckUpdateAcknowledgesTheDataRole(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + accessAckPath: {200, `{}`}})
	r := NewAWSScannerAccessAckResource()
	s := configured(t, r, c)
	plan := accessAckDataModel(true, "dynamodb")

	state, diags := doUpdate(t, r, s, accessAckModel(), plan)
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: accessAckPath, Body: map[string]interface{}{
		"spoke_cloud_account_id": "444455556666", "status": "deployed", "scan_data_stores": true, "data_store_types": []string{"dynamodb"},
	}})
	var got AWSScannerAccessAckResourceModel
	getState(t, state, &got)
	if !reflect.DeepEqual(got, plan) {
		t.Errorf("state = %+v", got)
	}
}

// A deployed ack without the data role clears Stream Security's recorded grant.
func TestScannerAccessAckUpdateRemovingTheDataRoleSendsTodaysBody(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + accessAckPath: {200, `{}`}})
	r := NewAWSScannerAccessAckResource()
	s := configured(t, r, c)

	_, diags := doUpdate(t, r, s, accessAckDataModel(true, "s3"), accessAckModel())
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: accessAckPath, Body: map[string]interface{}{
		"spoke_cloud_account_id": "444455556666", "status": "deployed",
	}})
}

func TestScannerAccessAckDeleteSendsTheDataRoleFromState(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + accessAckPath: {200, `{}`}})
	r := NewAWSScannerAccessAckResource()
	s := configured(t, r, c)

	requireNoDiags(t, doDelete(t, r, s, accessAckDataModel(true, "s3", "dynamodb")))

	api.expectCalls(apiCall{Method: http.MethodPut, URI: accessAckPath, Body: map[string]interface{}{
		"spoke_cloud_account_id": "444455556666", "status": "uninstalled", "scan_data_stores": true, "data_store_types": []string{"dynamodb", "s3"},
	}})
}

func TestScannerAccessAckDeleteAcknowledgesUninstalled(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + accessAckPath: {200, `{}`}})
	r := NewAWSScannerAccessAckResource()
	s := configured(t, r, c)

	requireNoDiags(t, doDelete(t, r, s, accessAckModel()))

	api.expectCalls(apiCall{Method: http.MethodPut, URI: accessAckPath, Body: map[string]interface{}{
		"spoke_cloud_account_id": "444455556666", "status": "uninstalled",
	}})
}

func TestScannerAccessAckReadKeepsStateWithoutCalls(t *testing.T) {
	api, c := newFakeAPI(t, nil)
	r := NewAWSScannerAccessAckResource()
	s := configured(t, r, c)

	state, diags := doRead(t, r, s, accessAckModel())
	requireNoDiags(t, diags)

	api.expectCalls()
	var got AWSScannerAccessAckResourceModel
	getState(t, state, &got)
	if !reflect.DeepEqual(got, accessAckModel()) {
		t.Errorf("state = %+v", got)
	}
}

func TestScannerAccessAckCreateErrors(t *testing.T) {
	cases := []struct {
		name string
		resp fakeResponse
		want []string
	}{
		// Also what an id that is no Stream Security account gets: the Stream API has no 404 here.
		{"not a hub", fakeResponse{409, `{"error":"Request failed with status code 409"}`},
			[]string{"409", "hub-1", "does not scan other accounts", "streamsec_aws_scanner_hub", "not its 12-digit AWS account id"}},
		{"bad request names the field", fakeResponse{400, `{"error":"Request failed with status code 400"}`}, []string{"400", "spoke_cloud_account_id"}},
		{"forbidden explained", fakeResponse{403, `{"error":"Request failed with status code 403"}`}, []string{"403", "hub-1", "trial"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + accessAckPath: tc.resp})
			r := NewAWSScannerAccessAckResource()
			s := configured(t, r, c)

			state, diags := doCreate(t, r, s, accessAckModel())

			requireError(t, diags, tc.want...)
			if !state.Raw.IsNull() {
				t.Errorf("a failed create left state %v", state.Raw)
			}
		})
	}
}

// Destroying the spoke's role must not be blocked by what only informs Stream: a gone or
// turned-off hub (404, 409), or a 403 (an expired trial refuses changes; a scoped token
// gets 403 for a deleted account).
func TestScannerAccessAckDeleteOfAGoneHubWarns(t *testing.T) {
	for _, status := range []int{403, 404, 409} {
		_, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + accessAckPath: {status, `{"error":"gone"}`}})
		r := NewAWSScannerAccessAckResource()
		s := configured(t, r, c)

		diags := doDelete(t, r, s, accessAckModel())

		if diags.HasError() || diags.WarningsCount() != 1 {
			t.Errorf("status %d: diagnostics = %s, want one warning", status, diagsText(diags))
		}
	}
}

func TestScannerAccessAckDeleteFailureIsAnError(t *testing.T) {
	_, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + accessAckPath: {500, `{"error":"Request failed with status code 500"}`}})
	r := NewAWSScannerAccessAckResource()
	s := configured(t, r, c)

	requireError(t, doDelete(t, r, s, accessAckModel()), "500")
}
