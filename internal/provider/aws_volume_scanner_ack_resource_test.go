package provider

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const volumeAckPath = "/api/accounts/accounts/acc-1/scanner-terraform-acknowledge"

func volumeAckModel(moduleVersion string) AWSVolumeScannerAckResourceModel {
	return AWSVolumeScannerAckResourceModel{
		AccountID:      types.StringValue("acc-1"),
		Region:         types.StringValue("us-east-1"),
		ModuleVersion:  types.StringValue(moduleVersion),
		DataStoreTypes: types.SetNull(types.StringType),
	}
}

func TestVolumeScannerAckCreateAcknowledgesDeployed(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + volumeAckPath: {200, `{"region":"us-east-1","status":"deployed"}`}})
	r := NewAWSVolumeScannerAckResource()
	s := configured(t, r, c)

	state, diags := doCreate(t, r, s, volumeAckModel("1.16.0"))
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: volumeAckPath, Body: map[string]interface{}{
		"region": "us-east-1", "status": "deployed", "module_version": "1.16.0",
	}})
	var got AWSVolumeScannerAckResourceModel
	getState(t, state, &got)
	if !reflect.DeepEqual(got, volumeAckModel("1.16.0")) {
		t.Errorf("state = %+v", got)
	}
}

func TestVolumeScannerAckUpdateAcknowledgesTheNewVersion(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + volumeAckPath: {200, `{}`}})
	r := NewAWSVolumeScannerAckResource()
	s := configured(t, r, c)

	next := volumeAckModel("1.17.0")
	next.ScanDataStores = types.BoolValue(true)
	state, diags := doUpdate(t, r, s, volumeAckModel("1.16.0"), next)
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: volumeAckPath, Body: map[string]interface{}{
		"region": "us-east-1", "status": "deployed", "module_version": "1.17.0", "scan_data_stores": true,
	}})
	var got AWSVolumeScannerAckResourceModel
	getState(t, state, &got)
	if !reflect.DeepEqual(got, next) {
		t.Errorf("state = %+v", got)
	}
}

func TestVolumeScannerAckSendsTheDataStoreSettingWhenSet(t *testing.T) {
	for _, on := range []bool{true, false} {
		api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + volumeAckPath: {200, `{}`}})
		r := NewAWSVolumeScannerAckResource()
		s := configured(t, r, c)
		model := volumeAckModel("1.16.0")
		model.ScanDataStores = types.BoolValue(on)

		state, diags := doCreate(t, r, s, model)
		requireNoDiags(t, diags)

		api.expectCalls(apiCall{Method: http.MethodPut, URI: volumeAckPath, Body: map[string]interface{}{
			"region": "us-east-1", "status": "deployed", "module_version": "1.16.0", "scan_data_stores": on,
		}})
		var got AWSVolumeScannerAckResourceModel
		getState(t, state, &got)
		if !reflect.DeepEqual(got, model) {
			t.Errorf("state = %+v", got)
		}
	}
}

func TestVolumeScannerAckSendsTheStoreTypesSorted(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + volumeAckPath: {200, `{}`}})
	r := NewAWSVolumeScannerAckResource()
	s := configured(t, r, c)
	model := volumeAckModel("1.17.0")
	model.ScanDataStores = types.BoolValue(true)
	model.DataStoreTypes = types.SetValueMust(types.StringType, []attr.Value{types.StringValue("s3"), types.StringValue("rds")})

	state, diags := doCreate(t, r, s, model)
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: volumeAckPath, Body: map[string]interface{}{
		"region": "us-east-1", "status": "deployed", "module_version": "1.17.0", "scan_data_stores": true,
		"data_store_types": []string{"rds", "s3"},
	}})
	var got AWSVolumeScannerAckResourceModel
	getState(t, state, &got)
	if !got.DataStoreTypes.Equal(model.DataStoreTypes) {
		t.Errorf("state data_store_types = %s", got.DataStoreTypes)
	}
}

func TestVolumeScannerAckUpdateLeavesOutAnUnsetDataStoreSetting(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + volumeAckPath: {200, `{}`}})
	r := NewAWSVolumeScannerAckResource()
	s := configured(t, r, c)
	prior := volumeAckModel("1.16.0")
	prior.ScanDataStores = types.BoolValue(true)

	_, diags := doUpdate(t, r, s, prior, volumeAckModel("1.16.0"))
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: volumeAckPath, Body: map[string]interface{}{
		"region": "us-east-1", "status": "deployed", "module_version": "1.16.0",
	}})
}

func TestVolumeScannerAckDeleteAcknowledgesUninstalled(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + volumeAckPath: {200, `{}`}})
	r := NewAWSVolumeScannerAckResource()
	s := configured(t, r, c)

	requireNoDiags(t, doDelete(t, r, s, volumeAckModel("1.16.0")))

	api.expectCalls(apiCall{Method: http.MethodPut, URI: volumeAckPath, Body: map[string]interface{}{
		"region": "us-east-1", "status": "uninstalled", "module_version": "1.16.0",
	}})
}

func TestVolumeScannerAckDeleteSendsTheStoreTypesFromState(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + volumeAckPath: {200, `{}`}})
	r := NewAWSVolumeScannerAckResource()
	s := configured(t, r, c)
	model := volumeAckModel("1.17.0")
	model.ScanDataStores = types.BoolValue(true)
	model.DataStoreTypes = types.SetValueMust(types.StringType, []attr.Value{types.StringValue("s3"), types.StringValue("dynamodb")})

	requireNoDiags(t, doDelete(t, r, s, model))

	api.expectCalls(apiCall{Method: http.MethodPut, URI: volumeAckPath, Body: map[string]interface{}{
		"region": "us-east-1", "status": "uninstalled", "module_version": "1.17.0", "scan_data_stores": true,
		"data_store_types": []string{"dynamodb", "s3"},
	}})
}

func TestVolumeScannerAckUpdateLeavesOutRemovedStoreTypes(t *testing.T) {
	api, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + volumeAckPath: {200, `{}`}})
	r := NewAWSVolumeScannerAckResource()
	s := configured(t, r, c)
	prior := volumeAckModel("1.17.0")
	prior.ScanDataStores = types.BoolValue(true)
	prior.DataStoreTypes = types.SetValueMust(types.StringType, []attr.Value{types.StringValue("rds")})
	next := volumeAckModel("1.17.0")
	next.ScanDataStores = types.BoolValue(true)

	_, diags := doUpdate(t, r, s, prior, next)
	requireNoDiags(t, diags)

	api.expectCalls(apiCall{Method: http.MethodPut, URI: volumeAckPath, Body: map[string]interface{}{
		"region": "us-east-1", "status": "deployed", "module_version": "1.17.0", "scan_data_stores": true,
	}})
}

func TestVolumeScannerAckReadKeepsStateWithoutCalls(t *testing.T) {
	api, c := newFakeAPI(t, nil)
	r := NewAWSVolumeScannerAckResource()
	s := configured(t, r, c)

	state, diags := doRead(t, r, s, volumeAckModel("1.16.0"))
	requireNoDiags(t, diags)

	api.expectCalls()
	var got AWSVolumeScannerAckResourceModel
	getState(t, state, &got)
	if !reflect.DeepEqual(got, volumeAckModel("1.16.0")) {
		t.Errorf("state = %+v", got)
	}
}

func TestVolumeScannerAckCreateErrors(t *testing.T) {
	cases := []struct {
		name string
		resp fakeResponse
		want []string
	}{
		// The account is not live yet (or is being deleted).
		{"conflict explained", fakeResponse{409, `{"error":"Request failed with status code 409"}`}, []string{"409", "acc-1", "not a connected AWS account", "streamsec_aws_account_ack"}},
		{"not found explained", fakeResponse{404, `{"error":"Request failed with status code 404"}`}, []string{"404", "acc-1", "streamsec_aws_account"}},
		{"bad request names the fields", fakeResponse{400, `{"error":"Request failed with status code 400"}`}, []string{"400", "region", "module_version"}},
		{"forbidden explained", fakeResponse{403, `{"error":"Request failed with status code 403"}`}, []string{"403", "acc-1", "trial"}},
		{"detail shown", fakeResponse{400, `{"detail":"invalid module_version"}`}, []string{"400", "invalid module_version"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + volumeAckPath: tc.resp})
			r := NewAWSVolumeScannerAckResource()
			s := configured(t, r, c)

			state, diags := doCreate(t, r, s, volumeAckModel("1.16.0"))

			requireError(t, diags, tc.want...)
			if !state.Raw.IsNull() {
				t.Errorf("a failed create left state %v", state.Raw)
			}
		})
	}
}

// An account already gone from Stream has no scanner to mark uninstalled, and a 403
// (an expired trial refuses changes; a scoped token gets 403 for a deleted account)
// must not block destroying the module either: the acknowledgement only informs Stream.
func TestVolumeScannerAckDeleteOfAGoneAccountWarns(t *testing.T) {
	for _, status := range []int{403, 404, 409} {
		_, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + volumeAckPath: {status, `{"error":"gone"}`}})
		r := NewAWSVolumeScannerAckResource()
		s := configured(t, r, c)

		diags := doDelete(t, r, s, volumeAckModel("1.16.0"))

		if diags.HasError() || diags.WarningsCount() != 1 {
			t.Errorf("status %d: diagnostics = %s, want one warning", status, diagsText(diags))
		}
	}
}

func TestVolumeScannerAckDeleteFailureIsAnError(t *testing.T) {
	_, c := newFakeAPI(t, map[string]fakeResponse{"PUT " + volumeAckPath: {500, `{"error":"boom"}`}})
	r := NewAWSVolumeScannerAckResource()
	s := configured(t, r, c)

	requireError(t, doDelete(t, r, s, volumeAckModel("1.16.0")), "500", "boom")
}
