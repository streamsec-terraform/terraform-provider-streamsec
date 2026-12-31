package provider

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sort"

	"terraform-provider-streamsec/internal/client"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ resource.Resource = &AWSVolumeScannerAckResource{}
var _ resource.ResourceWithConfigure = &AWSVolumeScannerAckResource{}

// The region shape the Stream API accepts, not a list of regions.
var awsRegionPattern = regexp.MustCompile(`^[a-z]{2,4}(-[a-z]{1,16}){1,3}-[0-9]{1,2}$`)

// The module version shape the Stream API accepts: a semantic version with an optional
// leading v, matched whole, up to 64 characters.
var moduleVersionPattern = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

// A store type's shape; Stream checks the type itself, so a new one needs no provider release.
var storeTypeName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

func NewAWSVolumeScannerAckResource() resource.Resource {
	return &AWSVolumeScannerAckResource{}
}

// AWSVolumeScannerAckResource tells Stream Security that the Terraform
// volume-scanner module is installed in a region, as the CloudFormation scanner
// stack's acknowledger does: this is what lets the scanner be a hub.
type AWSVolumeScannerAckResource struct {
	client *client.Client
}

type AWSVolumeScannerAckResourceModel struct {
	AccountID      types.String `tfsdk:"account_id"`
	Region         types.String `tfsdk:"region"`
	ModuleVersion  types.String `tfsdk:"module_version"`
	ScanDataStores types.Bool   `tfsdk:"scan_data_stores"`
	DataStoreTypes types.Set    `tfsdk:"data_store_types"`
}

type volumeScannerAckRequest struct {
	Region        string `json:"region"`
	Status        string `json:"status"`
	ModuleVersion string `json:"module_version"`
	// Omitted when unset; the API reads that as false.
	ScanDataStores *bool `json:"scan_data_stores,omitempty"`
	// Omitted when unset; the API reads that as every type.
	DataStoreTypes []string `json:"data_store_types,omitempty"`
}

func volumeScannerAckHints(accountID string) statusHints {
	return statusHints{
		http.StatusBadRequest: "Stream Security refused region or module_version: region must be an AWS region, such as us-east-1, and " +
			"module_version a version, such as 1.16.0 (a leading v and -pre or +build suffixes are allowed), of at most 64 characters.",
		http.StatusForbidden: fmt.Sprintf("The token has no access to account %s%s.", accountID, trialExpiredHint),
		http.StatusNotFound: fmt.Sprintf("Account %s is not in Stream Security: account_id takes the Stream Security account id "+
			"(streamsec_aws_account.<name>.id), not the 12-digit AWS account id.", accountID),
		http.StatusConflict: fmt.Sprintf("Account %s is not a connected AWS account in Stream Security yet, or is being deleted: "+
			"the scanner's install is acknowledged only after the account's own (streamsec_aws_account_ack).", accountID),
	}
}

func (r *AWSVolumeScannerAckResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aws_volume_scanner_ack"
}

func (r *AWSVolumeScannerAckResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Acknowledges a Terraform install of the agentless volume scanner in one region of an AWS account, " +
			"as the CloudFormation scanner stack does, so the scanner can be a hub (`streamsec_aws_scanner_hub`). " +
			"Destroying it reports the scanner uninstalled. Used by the `volume-scanner` module of `terraform-streamsec-aws-account`.",

		Attributes: map[string]schema.Attribute{
			"account_id": schema.StringAttribute{
				MarkdownDescription: "The Stream Security id of the AWS account (`streamsec_aws_account.<name>.id`). Changing it replaces the resource.",
				Required:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"region": schema.StringAttribute{
				MarkdownDescription: "The AWS region the scanner is installed in. Changing it replaces the resource.",
				Required:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(awsRegionPattern, "must be an AWS region, such as us-east-1"),
				},
			},
			"module_version": schema.StringAttribute{
				MarkdownDescription: "The version of the Terraform module that installed the scanner: `MAJOR.MINOR.PATCH`, with an optional " +
					"leading `v` and `-pre` or `+build` suffixes, at most 64 characters.",
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthAtMost(64),
					stringvalidator.RegexMatches(moduleVersionPattern, "must be a version such as 1.16.0 (a leading v and -pre or +build suffixes are allowed)"),
				},
			},
			"scan_data_stores": schema.BoolAttribute{
				MarkdownDescription: "Whether the install gave the scanner its data store permissions, to sample S3 buckets, DynamoDB " +
					"tables and RDS databases for sensitive data. Unset is the same as false. Stream Security records it only where the feature is available.",
				Optional: true,
			},
			"data_store_types": schema.SetAttribute{
				MarkdownDescription: "With `scan_data_stores`, which it requires: the store types the install's data permissions cover, such as `s3`, `dynamodb`, " +
					"`rds` and `kinesis`. Stream Security checks them and refuses a type it doesn't support. Unset is `s3`, `dynamodb` and `rds`.",
				ElementType: types.StringType,
				Optional:    true,
				Validators: []validator.Set{
					setvalidator.AlsoRequires(path.MatchRoot("scan_data_stores")),
					setvalidator.SizeAtLeast(1),
					setvalidator.ValueStringsAre(stringvalidator.RegexMatches(storeTypeName, "must be lower-case letters, digits and underscores, starting with a letter (up to 32 characters)")),
				},
			},
		},
	}
}

func (r *AWSVolumeScannerAckResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = providerClient(req.ProviderData, &resp.Diagnostics)
}

func (r *AWSVolumeScannerAckResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AWSVolumeScannerAckResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.acknowledge(ctx, data, "deployed"); err != nil {
		addAPIError(&resp.Diagnostics, "Unable to acknowledge the volume scanner", err, volumeScannerAckHints(data.AccountID.ValueString()))
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// Read keeps the state: the acknowledgement has nothing to read back.
func (r *AWSVolumeScannerAckResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
}

func (r *AWSVolumeScannerAckResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data AWSVolumeScannerAckResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.acknowledge(ctx, data, "deployed"); err != nil {
		addAPIError(&resp.Diagnostics, "Unable to acknowledge the volume scanner", err, volumeScannerAckHints(data.AccountID.ValueString()))
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AWSVolumeScannerAckResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data AWSVolumeScannerAckResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.acknowledge(ctx, data, "uninstalled"); err != nil {
		addDeleteError(&resp.Diagnostics, "Unable to acknowledge the volume scanner uninstall", "Volume scanner uninstall not recorded",
			err, volumeScannerAckHints(data.AccountID.ValueString()), uninstallGoneStatuses)
	}
}

func (r *AWSVolumeScannerAckResource) acknowledge(ctx context.Context, data AWSVolumeScannerAckResourceModel, status string) error {
	var diags diag.Diagnostics
	storeTypes := setToStrings(ctx, data.DataStoreTypes, &diags)
	if diags.HasError() {
		return fmt.Errorf("reading data_store_types: %s", diags.Errors()[0].Detail())
	}
	sort.Strings(storeTypes)
	return r.client.DoRESTRequest(ctx, http.MethodPut,
		client.AccountsPath(data.AccountID.ValueString(), "scanner-terraform-acknowledge"),
		volumeScannerAckRequest{
			Region: data.Region.ValueString(), Status: status, ModuleVersion: data.ModuleVersion.ValueString(),
			ScanDataStores: data.ScanDataStores.ValueBoolPointer(), DataStoreTypes: storeTypes,
		}, nil)
}
