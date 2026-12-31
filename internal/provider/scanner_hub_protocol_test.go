package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// These tests go through the provider server, as Terraform does: the schema
// Terraform sees, config validation, RequiresReplace and import.

func protocolServer(t *testing.T) (tfprotov6.ProviderServer, *tfprotov6.GetProviderSchemaResponse) {
	t.Helper()
	server := providerserver.NewProtocol6(New("test")())()
	resp, err := server.GetProviderSchema(context.Background(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("GetProviderSchema: %s", err)
	}
	requireNoProtocolErrors(t, resp.Diagnostics)
	return server, resp
}

func requireNoProtocolErrors(t *testing.T, diags []*tfprotov6.Diagnostic) {
	t.Helper()
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("error: %s: %s", d.Summary, d.Detail)
		}
	}
}

func protocolErrors(diags []*tfprotov6.Diagnostic) string {
	var parts []string
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			parts = append(parts, d.Summary+": "+d.Detail)
		}
	}
	return strings.Join(parts, "; ")
}

type wantAttribute struct {
	typ                                     tftypes.Type
	required, optional, computed, sensitive bool
}

var stringSetType = tftypes.Set{ElementType: tftypes.String}

func TestScannerHubSchemasAsTerraformSeesThem(t *testing.T) {
	_, resp := protocolServer(t)

	cases := []struct {
		name   string
		schema *tfprotov6.Schema
		attrs  map[string]wantAttribute
	}{
		{"data source streamsec_aws_scanner_hub_access", resp.DataSourceSchemas["streamsec_aws_scanner_hub_access"], map[string]wantAttribute{
			"hub_account_id":             {typ: tftypes.String, required: true},
			"hub_cloud_account_id":       {typ: tftypes.String, computed: true},
			"role_name":                  {typ: tftypes.String, computed: true},
			"external_id":                {typ: tftypes.String, computed: true, sensitive: true},
			"trusted_role_name_patterns": {typ: tftypes.List{ElementType: tftypes.String}, computed: true},
		}},
		{"resource streamsec_aws_scanner_hub", resp.ResourceSchemas["streamsec_aws_scanner_hub"], map[string]wantAttribute{
			"account_id":  {typ: tftypes.String, required: true},
			"coverage":    {typ: tftypes.String, required: true},
			"account_ids": {typ: stringSetType, optional: true},
		}},
		{"resource streamsec_gcp_scanner_hub", resp.ResourceSchemas["streamsec_gcp_scanner_hub"], map[string]wantAttribute{
			"account_id":  {typ: tftypes.String, required: true},
			"coverage":    {typ: tftypes.String, required: true},
			"account_ids": {typ: stringSetType, optional: true},
		}},
		{"resource streamsec_azure_scanner_hub", resp.ResourceSchemas["streamsec_azure_scanner_hub"], map[string]wantAttribute{
			"account_id":       {typ: tftypes.String, required: true},
			"subscription_id":  {typ: tftypes.String, required: true},
			"coverage":         {typ: tftypes.String, required: true},
			"subscription_ids": {typ: stringSetType, optional: true},
		}},
		{"resource streamsec_aws_volume_scanner_ack", resp.ResourceSchemas["streamsec_aws_volume_scanner_ack"], map[string]wantAttribute{
			"account_id":       {typ: tftypes.String, required: true},
			"region":           {typ: tftypes.String, required: true},
			"module_version":   {typ: tftypes.String, required: true},
			"scan_data_stores": {typ: tftypes.Bool, optional: true},
			"data_store_types": {typ: stringSetType, optional: true},
		}},
		{"resource streamsec_aws_scanner_access_ack", resp.ResourceSchemas["streamsec_aws_scanner_access_ack"], map[string]wantAttribute{
			"hub_account_id":         {typ: tftypes.String, required: true},
			"spoke_cloud_account_id": {typ: tftypes.String, required: true},
			"scan_data_stores":       {typ: tftypes.Bool, optional: true},
			"data_store_types":       {typ: stringSetType, optional: true},
		}},
		{"resource streamsec_azure_volume_scanner_ack", resp.ResourceSchemas["streamsec_azure_volume_scanner_ack"], map[string]wantAttribute{
			"account_id":      {typ: tftypes.String, required: true},
			"subscription_id": {typ: tftypes.String, required: true},
			"module_version":  {typ: tftypes.String, required: true},
			"resource_group":  {typ: tftypes.String, optional: true},
			"principal_id":    {typ: tftypes.String, optional: true},
		}},
		{"data source streamsec_azure_volume_scanner", resp.DataSourceSchemas["streamsec_azure_volume_scanner"], map[string]wantAttribute{
			"account_id":       {typ: tftypes.String, required: true},
			"subscription_id":  {typ: tftypes.String, required: true},
			"collection_token": {typ: tftypes.String, computed: true, sensitive: true},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.schema == nil {
				t.Fatal("not registered with the provider")
			}
			got := map[string]*tfprotov6.SchemaAttribute{}
			for _, a := range tc.schema.Block.Attributes {
				got[a.Name] = a
			}
			if len(got) != len(tc.attrs) {
				names := make([]string, 0, len(got))
				for name := range got {
					names = append(names, name)
				}
				t.Errorf("attributes = %v, want exactly %d", names, len(tc.attrs))
			}
			for name, want := range tc.attrs {
				a, ok := got[name]
				if !ok {
					t.Errorf("missing attribute %s", name)
					continue
				}
				if !a.Type.Equal(want.typ) || a.Required != want.required || a.Optional != want.optional ||
					a.Computed != want.computed || a.Sensitive != want.sensitive {
					t.Errorf("%s = {type %s required %v optional %v computed %v sensitive %v}, want %+v",
						name, a.Type, a.Required, a.Optional, a.Computed, a.Sensitive, want)
				}
			}
		})
	}
}

func objectValue(t *testing.T, schema *tfprotov6.Schema, attrs map[string]tftypes.Value) *tfprotov6.DynamicValue {
	t.Helper()
	typ := schema.ValueType()
	dv, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, attrs))
	if err != nil {
		t.Fatalf("NewDynamicValue: %s", err)
	}
	return &dv
}

func str(v string) tftypes.Value { return tftypes.NewValue(tftypes.String, v) }

func strSet(values ...string) tftypes.Value {
	elements := make([]tftypes.Value, len(values))
	for i, v := range values {
		elements[i] = str(v)
	}
	return tftypes.NewValue(stringSetType, elements)
}

var nullStrSet = tftypes.NewValue(stringSetType, nil)

var nullStr = tftypes.NewValue(tftypes.String, nil)

var nullBool = tftypes.NewValue(tftypes.Bool, nil)

func volumeAckTypes(storeTypes tftypes.Value) map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"account_id": str("acc-1"), "region": str("us-east-1"), "module_version": str("1.17.0"),
		"scan_data_stores": tftypes.NewValue(tftypes.Bool, true), "data_store_types": storeTypes,
	}
}

func accessAckData(scan, storeTypes tftypes.Value) map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"hub_account_id": str("hub-1"), "spoke_cloud_account_id": str("444455556666"), "scan_data_stores": scan, "data_store_types": storeTypes,
	}
}

func azureAck(accountID, subscriptionID, version string, resourceGroup tftypes.Value) map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"account_id": str(accountID), "subscription_id": str(subscriptionID), "module_version": str(version), "resource_group": resourceGroup,
		"principal_id": nullStr,
	}
}

// The module sends the identity's resource group with it: Stream Security looks for the identity there.
func azureAckWithPrincipal(principalID string) map[string]tftypes.Value {
	attrs := azureAck(azureAccount, azureSubscription, "1.6.0", str("streamsec-scanner-tf"))
	attrs["principal_id"] = str(principalID)
	return attrs
}

func azureHub(accountID, subscriptionID, coverage string, subscriptionIDs tftypes.Value) map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"account_id": str(accountID), "subscription_id": str(subscriptionID), "coverage": str(coverage), "subscription_ids": subscriptionIDs,
	}
}

func TestScannerHubConfigValidation(t *testing.T) {
	server, resp := protocolServer(t)

	cases := []struct {
		name      string
		typeName  string
		attrs     map[string]tftypes.Value
		wantError string
	}{
		{"selected with accounts", "streamsec_aws_scanner_hub",
			map[string]tftypes.Value{"account_id": str("hub-1"), "coverage": str("selected"), "account_ids": strSet("acc-a")}, ""},
		{"all", "streamsec_aws_scanner_hub",
			map[string]tftypes.Value{"account_id": str("hub-1"), "coverage": str("all"), "account_ids": nullStrSet}, ""},
		{"coverage none is for destroy only", "streamsec_aws_scanner_hub",
			map[string]tftypes.Value{"account_id": str("hub-1"), "coverage": str("none"), "account_ids": nullStrSet}, "coverage"},
		{"selected needs account_ids", "streamsec_aws_scanner_hub",
			map[string]tftypes.Value{"account_id": str("hub-1"), "coverage": str("selected"), "account_ids": nullStrSet}, "account_ids"},
		{"all takes no account_ids", "streamsec_aws_scanner_hub",
			map[string]tftypes.Value{"account_id": str("hub-1"), "coverage": str("all"), "account_ids": strSet("acc-a")}, "account_ids"},
		{"empty account id in account_ids", "streamsec_aws_scanner_hub",
			map[string]tftypes.Value{"account_id": str("hub-1"), "coverage": str("selected"), "account_ids": strSet("")}, "account_ids"},
		{"gcp selected needs account_ids", "streamsec_gcp_scanner_hub",
			map[string]tftypes.Value{"account_id": str("gcp-hub"), "coverage": str("selected"), "account_ids": nullStrSet}, "account_ids"},
		{"gcp all", "streamsec_gcp_scanner_hub",
			map[string]tftypes.Value{"account_id": str("gcp-hub"), "coverage": str("all"), "account_ids": nullStrSet}, ""},
		{"azure hub selected", "streamsec_azure_scanner_hub", azureHub(azureAccount, azureSubscription, "selected", strSet("00000000-0000-0000-0000-0000000000b2")), ""},
		{"azure hub all", "streamsec_azure_scanner_hub", azureHub(azureAccount, azureSubscription, "all", nullStrSet), ""},
		{"azure hub selected needs subscription_ids", "streamsec_azure_scanner_hub", azureHub(azureAccount, azureSubscription, "selected", nullStrSet), "subscription_ids"},
		{"azure hub all takes no subscription_ids", "streamsec_azure_scanner_hub", azureHub(azureAccount, azureSubscription, "all", strSet("00000000-0000-0000-0000-0000000000b2")), "subscription_ids"},
		{"azure hub takes the Stream Security id", "streamsec_azure_scanner_hub", azureHub("11111111-2222-3333-4444-555555555555", azureSubscription, "all", nullStrSet), "account_id"},
		{"azure hub subscription in uppercase", "streamsec_azure_scanner_hub", azureHub(azureAccount, "ABCDEF00-1111-2222-3333-444444444444", "all", nullStrSet), "subscription_id"},
		{"azure hub covered subscription not a GUID", "streamsec_azure_scanner_hub", azureHub(azureAccount, azureSubscription, "selected", strSet("production")), "subscription_ids"},
		{"spoke id is 12 digits", "streamsec_aws_scanner_access_ack",
			map[string]tftypes.Value{"hub_account_id": str("hub-1"), "spoke_cloud_account_id": str("4444"), "scan_data_stores": nullBool, "data_store_types": nullStrSet}, "spoke_cloud_account_id"},
		{"spoke ok", "streamsec_aws_scanner_access_ack", accessAckData(nullBool, nullStrSet), ""},
		{"access ack store types", "streamsec_aws_scanner_access_ack", accessAckData(tftypes.NewValue(tftypes.Bool, true), strSet("s3", "rds")), ""},
		{"access ack store type Stream checks", "streamsec_aws_scanner_access_ack", accessAckData(tftypes.NewValue(tftypes.Bool, true), strSet("s3", "kinesis")), ""},
		{"access ack store type badly formed", "streamsec_aws_scanner_access_ack", accessAckData(tftypes.NewValue(tftypes.Bool, true), strSet("s3", "EBS!")), "data_store_types"},
		{"access ack no store types", "streamsec_aws_scanner_access_ack", accessAckData(tftypes.NewValue(tftypes.Bool, true), strSet()), "data_store_types"},
		{"access ack store types without scan_data_stores", "streamsec_aws_scanner_access_ack", accessAckData(nullBool, strSet("s3")), "data_store_types"},
		{"region shape", "streamsec_aws_volume_scanner_ack",
			map[string]tftypes.Value{"account_id": str("acc-1"), "region": str("US East 1"), "module_version": str("1.16.0"), "scan_data_stores": nullBool, "data_store_types": nullStrSet}, "region"},
		// The format the Stream API accepts: v?MAJOR.MINOR.PATCH(-pre)?(+build)?, at most 64 characters.
		{"module_version too long", "streamsec_aws_volume_scanner_ack",
			map[string]tftypes.Value{"account_id": str("acc-1"), "region": str("us-east-1"), "module_version": str("1.2.3-" + strings.Repeat("a", 59)), "scan_data_stores": nullBool, "data_store_types": nullStrSet}, "module_version"},
		{"module_version of 64", "streamsec_aws_volume_scanner_ack",
			map[string]tftypes.Value{"account_id": str("acc-1"), "region": str("us-east-1"), "module_version": str("1.2.3-" + strings.Repeat("a", 58)), "scan_data_stores": nullBool, "data_store_types": nullStrSet}, ""},
		{"module_version with v, pre-release and build", "streamsec_aws_volume_scanner_ack",
			map[string]tftypes.Value{"account_id": str("acc-1"), "region": str("us-east-1"), "module_version": str("v1.16.0-rc.1+build.5"), "scan_data_stores": nullBool, "data_store_types": nullStrSet}, ""},
		{"module_version not a version", "streamsec_aws_volume_scanner_ack",
			map[string]tftypes.Value{"account_id": str("acc-1"), "region": str("us-east-1"), "module_version": str("latest"), "scan_data_stores": nullBool, "data_store_types": nullStrSet}, "module_version"},
		{"module_version of two parts", "streamsec_aws_volume_scanner_ack",
			map[string]tftypes.Value{"account_id": str("acc-1"), "region": str("us-east-1"), "module_version": str("1.16"), "scan_data_stores": nullBool, "data_store_types": nullStrSet}, "module_version"},
		// The whole value must match, not just a part of it.
		{"module_version with a prefix", "streamsec_aws_volume_scanner_ack",
			map[string]tftypes.Value{"account_id": str("acc-1"), "region": str("us-east-1"), "module_version": str("release-1.16.0"), "scan_data_stores": nullBool, "data_store_types": nullStrSet}, "module_version"},
		{"module_version with trailing junk", "streamsec_aws_volume_scanner_ack",
			map[string]tftypes.Value{"account_id": str("acc-1"), "region": str("us-east-1"), "module_version": str("1.16.0_rc"), "scan_data_stores": nullBool, "data_store_types": nullStrSet}, "module_version"},
		{"module_version with an empty suffix", "streamsec_aws_volume_scanner_ack",
			map[string]tftypes.Value{"account_id": str("acc-1"), "region": str("us-east-1"), "module_version": str("1.16.0-"), "scan_data_stores": nullBool, "data_store_types": nullStrSet}, "module_version"},
		{"volume ack store types", "streamsec_aws_volume_scanner_ack", volumeAckTypes(strSet("s3", "rds")), ""},
		{"volume ack store type Stream checks", "streamsec_aws_volume_scanner_ack", volumeAckTypes(strSet("s3", "kinesis")), ""},
		{"volume ack store type badly formed", "streamsec_aws_volume_scanner_ack", volumeAckTypes(strSet("s3", "EBS!")), "data_store_types"},
		{"volume ack no store types", "streamsec_aws_volume_scanner_ack", volumeAckTypes(strSet()), "data_store_types"},
		{"volume ack store types without scan_data_stores", "streamsec_aws_volume_scanner_ack", func() map[string]tftypes.Value {
			attrs := volumeAckTypes(strSet("s3"))
			attrs["scan_data_stores"] = nullBool
			return attrs
		}(), "data_store_types"},
		{"volume ack ok", "streamsec_aws_volume_scanner_ack",
			map[string]tftypes.Value{"account_id": str("acc-1"), "region": str("us-gov-west-1"), "module_version": str("1.16.0"), "scan_data_stores": nullBool, "data_store_types": nullStrSet}, ""},
		{"azure ack ok", "streamsec_azure_volume_scanner_ack", azureAck(azureAccount, azureSubscription, "1.6.0", str("streamsec-scanner-tf(prod)_1")), ""},
		{"azure ack without a resource group", "streamsec_azure_volume_scanner_ack", azureAck(azureAccount, azureSubscription, "1.6.0", nullStr), ""},
		// The tenant's own GUID is the easy mistake: it is streamsec_azure_tenant's tenant_id.
		{"azure ack takes the Stream Security id", "streamsec_azure_volume_scanner_ack", azureAck("11111111-2222-3333-4444-555555555555", azureSubscription, "1.6.0", nullStr), "account_id"},
		{"azure subscription in uppercase", "streamsec_azure_volume_scanner_ack", azureAck(azureAccount, "ABCDEF00-1111-2222-3333-444444444444", "1.6.0", nullStr), "subscription_id"},
		{"azure subscription not a GUID", "streamsec_azure_volume_scanner_ack", azureAck(azureAccount, "production", "1.6.0", nullStr), "subscription_id"},
		{"azure module_version not a version", "streamsec_azure_volume_scanner_ack", azureAck(azureAccount, azureSubscription, "latest", nullStr), "module_version"},
		{"azure resource group with a space", "streamsec_azure_volume_scanner_ack", azureAck(azureAccount, azureSubscription, "1.6.0", str("scanner rg")), "resource_group"},
		{"azure resource group over 90 characters", "streamsec_azure_volume_scanner_ack", azureAck(azureAccount, azureSubscription, "1.6.0", str(strings.Repeat("r", 91))), "resource_group"},
		{"azure ack with the identity's principal", "streamsec_azure_volume_scanner_ack", azureAckWithPrincipal("00000000-0000-0000-0000-00000000000a"), ""},
		{"azure ack principal not a GUID", "streamsec_azure_volume_scanner_ack", azureAckWithPrincipal("streamsec-scanner-mi"), "principal_id"},
		{"azure ack principal without its resource group", "streamsec_azure_volume_scanner_ack", func() map[string]tftypes.Value {
			attrs := azureAckWithPrincipal("00000000-0000-0000-0000-00000000000a")
			attrs["resource_group"] = nullStr
			return attrs
		}(), "principal_id"},
		{"azure resource group of 90 letters", "streamsec_azure_volume_scanner_ack", azureAck(azureAccount, azureSubscription, "1.6.0", str(strings.Repeat("ü", 90))), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := server.ValidateResourceConfig(context.Background(), &tfprotov6.ValidateResourceConfigRequest{
				TypeName: tc.typeName,
				Config:   objectValue(t, resp.ResourceSchemas[tc.typeName], tc.attrs),
			})
			if err != nil {
				t.Fatalf("ValidateResourceConfig: %s", err)
			}
			errs := protocolErrors(out.Diagnostics)
			if tc.wantError == "" && errs != "" {
				t.Fatalf("unexpected errors: %s", errs)
			}
			if tc.wantError != "" {
				var onAttr bool
				for _, d := range out.Diagnostics {
					if d.Severity == tfprotov6.DiagnosticSeverityError && d.Attribute != nil && len(d.Attribute.Steps()) > 0 &&
						d.Attribute.Steps()[0] == tftypes.AttributeName(tc.wantError) {
						onAttr = true
					}
				}
				if !onAttr {
					t.Fatalf("want an error on %s, got: %q", tc.wantError, errs)
				}
			}
		})
	}
}

func TestScannerHubPlanReplacesOnIdentityChanges(t *testing.T) {
	server, resp := protocolServer(t)

	hub := func(accountID, coverage string, ids tftypes.Value) map[string]tftypes.Value {
		return map[string]tftypes.Value{"account_id": str(accountID), "coverage": str(coverage), "account_ids": ids}
	}
	volumeAck := func(accountID, region, version string) map[string]tftypes.Value {
		return map[string]tftypes.Value{"account_id": str(accountID), "region": str(region), "module_version": str(version), "scan_data_stores": nullBool, "data_store_types": nullStrSet}
	}
	accessAck := func(hubID, spoke string) map[string]tftypes.Value {
		return map[string]tftypes.Value{"hub_account_id": str(hubID), "spoke_cloud_account_id": str(spoke), "scan_data_stores": nullBool, "data_store_types": nullStrSet}
	}

	cases := []struct {
		name        string
		typeName    string
		prior, next map[string]tftypes.Value
		wantReplace string // "" = an update in place
	}{
		{"hub account", "streamsec_aws_scanner_hub", hub("hub-1", "all", nullStrSet), hub("hub-2", "all", nullStrSet), "account_id"},
		{"hub coverage", "streamsec_aws_scanner_hub", hub("hub-1", "all", nullStrSet), hub("hub-1", "selected", strSet("acc-a")), ""},
		{"hub accounts", "streamsec_aws_scanner_hub", hub("hub-1", "selected", strSet("acc-a")), hub("hub-1", "selected", strSet("acc-b")), ""},
		{"volume ack account", "streamsec_aws_volume_scanner_ack", volumeAck("acc-1", "us-east-1", "1.16.0"), volumeAck("acc-2", "us-east-1", "1.16.0"), "account_id"},
		{"volume ack region", "streamsec_aws_volume_scanner_ack", volumeAck("acc-1", "us-east-1", "1.16.0"), volumeAck("acc-1", "eu-west-1", "1.16.0"), "region"},
		{"volume ack version", "streamsec_aws_volume_scanner_ack", volumeAck("acc-1", "us-east-1", "1.16.0"), volumeAck("acc-1", "us-east-1", "1.17.0"), ""},
		{"volume ack data stores", "streamsec_aws_volume_scanner_ack", volumeAck("acc-1", "us-east-1", "1.16.0"), func() map[string]tftypes.Value {
			attrs := volumeAck("acc-1", "us-east-1", "1.16.0")
			attrs["scan_data_stores"] = tftypes.NewValue(tftypes.Bool, true)
			return attrs
		}(), ""},
		{"access ack hub", "streamsec_aws_scanner_access_ack", accessAck("hub-1", "444455556666"), accessAck("hub-2", "444455556666"), "hub_account_id"},
		{"access ack spoke", "streamsec_aws_scanner_access_ack", accessAck("hub-1", "444455556666"), accessAck("hub-1", "777788889999"), "spoke_cloud_account_id"},
		{"access ack data role", "streamsec_aws_scanner_access_ack", accessAck("hub-1", "444455556666"),
			accessAckData(tftypes.NewValue(tftypes.Bool, true), strSet("s3")), ""},
		{"access ack store types", "streamsec_aws_scanner_access_ack", accessAckData(tftypes.NewValue(tftypes.Bool, true), strSet("s3")),
			accessAckData(tftypes.NewValue(tftypes.Bool, true), strSet("s3", "rds")), ""},
		{"azure ack tenant", "streamsec_azure_volume_scanner_ack", azureAck(azureAccount, azureSubscription, "1.6.0", nullStr),
			azureAck("64b7f9a1c2d3e4f5a6b7c8d0", azureSubscription, "1.6.0", nullStr), "account_id"},
		{"azure ack subscription", "streamsec_azure_volume_scanner_ack", azureAck(azureAccount, azureSubscription, "1.6.0", nullStr),
			azureAck(azureAccount, "00000000-1111-2222-3333-555555555555", "1.6.0", nullStr), "subscription_id"},
		{"azure ack version", "streamsec_azure_volume_scanner_ack", azureAck(azureAccount, azureSubscription, "1.6.0", nullStr),
			azureAck(azureAccount, azureSubscription, "1.7.0", nullStr), ""},
		{"azure ack resource group", "streamsec_azure_volume_scanner_ack", azureAck(azureAccount, azureSubscription, "1.6.0", nullStr),
			azureAck(azureAccount, azureSubscription, "1.6.0", str("streamsec-scanner-tf")), ""},
		{"azure ack principal", "streamsec_azure_volume_scanner_ack", azureAckWithPrincipal("00000000-0000-0000-0000-00000000000a"),
			azureAckWithPrincipal("00000000-0000-0000-0000-00000000000b"), ""},
		{"gcp hub project", "streamsec_gcp_scanner_hub", hub("hub-1", "all", nullStrSet), hub("hub-2", "all", nullStrSet), "account_id"},
		{"gcp hub projects", "streamsec_gcp_scanner_hub", hub("hub-1", "selected", strSet("project-a")), hub("hub-1", "selected", strSet("project-b")), ""},
		{"azure hub tenant", "streamsec_azure_scanner_hub", azureHub(azureAccount, azureSubscription, "all", nullStrSet),
			azureHub("64b7f9a1c2d3e4f5a6b7c8d0", azureSubscription, "all", nullStrSet), "account_id"},
		{"azure hub subscription", "streamsec_azure_scanner_hub", azureHub(azureAccount, azureSubscription, "all", nullStrSet),
			azureHub(azureAccount, "00000000-1111-2222-3333-555555555555", "all", nullStrSet), "subscription_id"},
		{"azure hub coverage", "streamsec_azure_scanner_hub", azureHub(azureAccount, azureSubscription, "all", nullStrSet),
			azureHub(azureAccount, azureSubscription, "selected", strSet("00000000-0000-0000-0000-0000000000b2")), ""},
		{"azure hub covered subscriptions", "streamsec_azure_scanner_hub",
			azureHub(azureAccount, azureSubscription, "selected", strSet("00000000-0000-0000-0000-0000000000b2")),
			azureHub(azureAccount, azureSubscription, "selected", strSet("00000000-0000-0000-0000-0000000000b3")), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			schema := resp.ResourceSchemas[tc.typeName]
			next := objectValue(t, schema, tc.next)
			out, err := server.PlanResourceChange(context.Background(), &tfprotov6.PlanResourceChangeRequest{
				TypeName:         tc.typeName,
				PriorState:       objectValue(t, schema, tc.prior),
				ProposedNewState: next,
				Config:           next,
			})
			if err != nil {
				t.Fatalf("PlanResourceChange: %s", err)
			}
			requireNoProtocolErrors(t, out.Diagnostics)
			var replace []string
			for _, p := range out.RequiresReplace {
				replace = append(replace, p.String())
			}
			if tc.wantReplace == "" && len(replace) > 0 {
				t.Errorf("RequiresReplace = %v, want an update in place", replace)
			}
			if tc.wantReplace != "" && (len(out.RequiresReplace) != 1 ||
				!out.RequiresReplace[0].Equal(tftypes.NewAttributePath().WithAttributeName(tc.wantReplace))) {
				t.Errorf("RequiresReplace = %v, want [%s]", replace, tc.wantReplace)
			}
		})
	}
}

// volume-scanner-access is used with depends_on on its hub, so while the hub has changes
// Terraform reads the module's data sources at apply and spoke_cloud_account_id is unknown at
// plan. That alone must not replace the ack, which would record the spoke's access removed,
// then deployed.
func TestScannerAccessAckPlanKeepsSpokeWhileUnknown(t *testing.T) {
	server, resp := protocolServer(t)
	schema := resp.ResourceSchemas["streamsec_aws_scanner_access_ack"]
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	existing := tftypes.NewValue(schema.ValueType(), map[string]tftypes.Value{
		"hub_account_id": str("hub-1"), "spoke_cloud_account_id": str("444455556666"), "scan_data_stores": nullBool, "data_store_types": nullStrSet,
	})

	cases := []struct {
		name        string
		prior       tftypes.Value
		hub         string
		wantReplace string // "" = no replacement
		wantSpoke   tftypes.Value
	}{
		{"existing ack keeps its spoke", existing, "hub-1", "", str("444455556666")},
		// Only the hub forces it; Terraform then plans the new object as below.
		{"new hub replaces the ack", existing, "hub-2", "hub_account_id", str("444455556666")},
		// Also how Terraform plans the new object of a replacement.
		{"new ack waits for apply", tftypes.NewValue(schema.ValueType(), nil), "hub-1", "", unknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prior, err := tfprotov6.NewDynamicValue(schema.ValueType(), tc.prior)
			if err != nil {
				t.Fatalf("NewDynamicValue: %s", err)
			}
			config := objectValue(t, schema, map[string]tftypes.Value{
				"hub_account_id": str(tc.hub), "spoke_cloud_account_id": unknown, "scan_data_stores": nullBool, "data_store_types": nullStrSet,
			})
			out, err := server.PlanResourceChange(context.Background(), &tfprotov6.PlanResourceChangeRequest{
				TypeName:         "streamsec_aws_scanner_access_ack",
				PriorState:       &prior,
				ProposedNewState: config,
				Config:           config,
			})
			if err != nil {
				t.Fatalf("PlanResourceChange: %s", err)
			}
			requireNoProtocolErrors(t, out.Diagnostics)
			var replace []string
			for _, p := range out.RequiresReplace {
				replace = append(replace, p.String())
			}
			if tc.wantReplace == "" && len(replace) > 0 {
				t.Errorf("RequiresReplace = %v, want none", replace)
			}
			if tc.wantReplace != "" && (len(out.RequiresReplace) != 1 ||
				!out.RequiresReplace[0].Equal(tftypes.NewAttributePath().WithAttributeName(tc.wantReplace))) {
				t.Errorf("RequiresReplace = %v, want [%s]", replace, tc.wantReplace)
			}
			planned, err := out.PlannedState.Unmarshal(schema.ValueType())
			if err != nil {
				t.Fatalf("Unmarshal: %s", err)
			}
			var attrs map[string]tftypes.Value
			if err := planned.As(&attrs); err != nil {
				t.Fatalf("As: %s", err)
			}
			if !attrs["spoke_cloud_account_id"].Equal(tc.wantSpoke) {
				t.Errorf("planned spoke_cloud_account_id = %s, want %s", attrs["spoke_cloud_account_id"], tc.wantSpoke)
			}
		})
	}
}

// A volume-scanner module derives the ack's tenant and subscription from data sources, which a
// depends_on defers to apply whenever what it depends on has changes. That alone must not
// replace the ack, which would record the scanner uninstalled, then deployed.
func TestAzureVolumeScannerAckPlanKeepsItsIdsWhileUnknown(t *testing.T) {
	server, resp := protocolServer(t)
	schema := resp.ResourceSchemas["streamsec_azure_volume_scanner_ack"]
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	prior, err := tfprotov6.NewDynamicValue(schema.ValueType(),
		tftypes.NewValue(schema.ValueType(), azureAck(azureAccount, azureSubscription, "1.6.0", nullStr)))
	if err != nil {
		t.Fatalf("NewDynamicValue: %s", err)
	}
	config := objectValue(t, schema, map[string]tftypes.Value{
		"account_id": unknown, "subscription_id": unknown, "module_version": str("1.6.0"), "resource_group": nullStr,
		"principal_id": nullStr,
	})
	out, err := server.PlanResourceChange(context.Background(), &tfprotov6.PlanResourceChangeRequest{
		TypeName:         "streamsec_azure_volume_scanner_ack",
		PriorState:       &prior,
		ProposedNewState: config,
		Config:           config,
	})
	if err != nil {
		t.Fatalf("PlanResourceChange: %s", err)
	}
	requireNoProtocolErrors(t, out.Diagnostics)
	if len(out.RequiresReplace) > 0 {
		t.Errorf("RequiresReplace = %v, want none", out.RequiresReplace)
	}
	planned, err := out.PlannedState.Unmarshal(schema.ValueType())
	if err != nil {
		t.Fatalf("Unmarshal: %s", err)
	}
	var attrs map[string]tftypes.Value
	if err := planned.As(&attrs); err != nil {
		t.Fatalf("As: %s", err)
	}
	if !attrs["account_id"].Equal(str(azureAccount)) || !attrs["subscription_id"].Equal(str(azureSubscription)) {
		t.Errorf("planned = %v, want the ids in state", attrs)
	}
}

func TestScannerHubImportThroughTheProvider(t *testing.T) {
	server, resp := protocolServer(t)

	out, err := server.ImportResourceState(context.Background(), &tfprotov6.ImportResourceStateRequest{
		TypeName: "streamsec_aws_scanner_hub",
		ID:       "hub-1",
	})
	if err != nil {
		t.Fatalf("ImportResourceState: %s", err)
	}
	requireNoProtocolErrors(t, out.Diagnostics)
	if len(out.ImportedResources) != 1 {
		t.Fatalf("imported %d resources, want 1", len(out.ImportedResources))
	}
	value, err := out.ImportedResources[0].State.Unmarshal(resp.ResourceSchemas["streamsec_aws_scanner_hub"].ValueType())
	if err != nil {
		t.Fatalf("Unmarshal: %s", err)
	}
	var attrs map[string]tftypes.Value
	if err := value.As(&attrs); err != nil {
		t.Fatalf("As: %s", err)
	}
	var accountID string
	if err := attrs["account_id"].As(&accountID); err != nil || accountID != "hub-1" {
		t.Errorf("imported account_id = %q (%v), want hub-1", accountID, err)
	}
}

// An Azure hub is imported by its name in Stream Security, "<account_id>:<subscription_id>".
func TestAzureScannerHubImportSplitsTheHubsName(t *testing.T) {
	server, resp := protocolServer(t)

	out, err := server.ImportResourceState(context.Background(), &tfprotov6.ImportResourceStateRequest{
		TypeName: "streamsec_azure_scanner_hub",
		ID:       azureAccount + ":" + azureSubscription,
	})
	if err != nil {
		t.Fatalf("ImportResourceState: %s", err)
	}
	requireNoProtocolErrors(t, out.Diagnostics)
	if len(out.ImportedResources) != 1 {
		t.Fatalf("imported %d resources, want 1", len(out.ImportedResources))
	}
	value, err := out.ImportedResources[0].State.Unmarshal(resp.ResourceSchemas["streamsec_azure_scanner_hub"].ValueType())
	if err != nil {
		t.Fatalf("Unmarshal: %s", err)
	}
	var attrs map[string]tftypes.Value
	if err := value.As(&attrs); err != nil {
		t.Fatalf("As: %s", err)
	}
	var accountID, subscriptionID string
	if err := attrs["account_id"].As(&accountID); err != nil || accountID != azureAccount {
		t.Errorf("imported account_id = %q (%v), want %s", accountID, err, azureAccount)
	}
	if err := attrs["subscription_id"].As(&subscriptionID); err != nil || subscriptionID != azureSubscription {
		t.Errorf("imported subscription_id = %q (%v), want %s", subscriptionID, err, azureSubscription)
	}

	bad, err := server.ImportResourceState(context.Background(), &tfprotov6.ImportResourceStateRequest{
		TypeName: "streamsec_azure_scanner_hub",
		ID:       azureSubscription,
	})
	if err != nil {
		t.Fatalf("ImportResourceState: %s", err)
	}
	if !strings.Contains(protocolErrors(bad.Diagnostics), "<account_id>:<subscription_id>") {
		t.Errorf("an id without the tenant gave %q, want the expected form", protocolErrors(bad.Diagnostics))
	}
}
