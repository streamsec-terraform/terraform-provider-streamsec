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

var _ resource.Resource = &AWSScannerAccessAckResource{}
var _ resource.ResourceWithConfigure = &AWSScannerAccessAckResource{}

func NewAWSScannerAccessAckResource() resource.Resource {
	return &AWSScannerAccessAckResource{}
}

// AWSScannerAccessAckResource tells Stream Security that an AWS account now has
// the role a hub's scanner assumes to scan it, as the CloudFormation access
// stack's acknowledger does, without Terraform holding the hub's acknowledge token.
type AWSScannerAccessAckResource struct {
	client *client.Client
}

type AWSScannerAccessAckResourceModel struct {
	HubAccountID        types.String `tfsdk:"hub_account_id"`
	SpokeCloudAccountID types.String `tfsdk:"spoke_cloud_account_id"`
	ScanDataStores      types.Bool   `tfsdk:"scan_data_stores"`
	DataStoreTypes      types.Set    `tfsdk:"data_store_types"`
}

type scannerAccessAckRequest struct {
	SpokeCloudAccountID string `json:"spoke_cloud_account_id"`
	Status              string `json:"status"`
	ScanDataStores      *bool  `json:"scan_data_stores,omitempty"`
	// Omitted when unset and scan_data_stores isn't true.
	DataStoreTypes []string `json:"data_store_types,omitempty"`
}

func scannerAccessAckHints(hubAccountID string) statusHints {
	return statusHints{
		http.StatusBadRequest: "Stream Security refused spoke_cloud_account_id: it must be a 12-digit AWS account id.",
		http.StatusForbidden:  fmt.Sprintf("The token has no access to account %s%s.", hubAccountID, trialExpiredHint),
		// Also the answer for an id that is no Stream Security account: there is no 404 here.
		http.StatusConflict: fmt.Sprintf("Account %s's scanner does not scan other accounts: make it a hub with streamsec_aws_scanner_hub "+
			"first. hub_account_id takes the hub's Stream Security account id (streamsec_aws_scanner_hub.<name>.account_id), "+
			"not its 12-digit AWS account id.", hubAccountID),
	}
}

// keepSpokeWhileUnknown plans the spoke id in state while the configured one is unknown, so
// RequiresReplace after it doesn't replace the ack. volume-scanner-access is used with
// depends_on on its hub, so whenever the hub has changes Terraform reads the module's data
// sources at apply and the spoke's caller identity is unknown at plan. The framework's
// UseStateForUnknown skips unknown config values.
//
// The ack then plans no change, showing the id in state, and Terraform doesn't touch it at
// apply. Should the account id turn out different, the first plan that knows it replaces the
// ack: the old spoke's access reported uninstalled, the new one's deployed. A replacement
// (hub_account_id changed) is planned without prior state, so its spoke id stays unknown.
type keepSpokeWhileUnknown struct{}

func (keepSpokeWhileUnknown) Description(ctx context.Context) string {
	return "Keeps the spoke id in state while the configured one is unknown."
}

func (m keepSpokeWhileUnknown) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (keepSpokeWhileUnknown) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.StateValue.IsNull() || !req.ConfigValue.IsUnknown() {
		return
	}
	resp.PlanValue = req.StateValue
}

func (r *AWSScannerAccessAckResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aws_scanner_access_ack"
}

func (r *AWSScannerAccessAckResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Acknowledges that an AWS account (a spoke) has the `StreamScannerSpokeRole` a hub's scanner assumes to scan it, " +
			"as the CloudFormation scanner access stack does, and with `scan_data_stores`, its data role. Destroying it reports the role uninstalled. " +
			"Used by the `volume-scanner-access` module of `terraform-streamsec-aws-account`.",

		Attributes: map[string]schema.Attribute{
			"hub_account_id": schema.StringAttribute{
				MarkdownDescription: "The Stream Security id of the hub's AWS account (`streamsec_aws_scanner_hub.<name>.account_id`). Changing it replaces the resource.",
				Required:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"spoke_cloud_account_id": schema.StringAttribute{
				MarkdownDescription: "The 12-digit AWS account id of the spoke the role is in. Changing it replaces the resource; " +
					"while it is unknown at plan, the id in state is kept.",
				Required: true,
				PlanModifiers: []planmodifier.String{
					keepSpokeWhileUnknown{},
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(regexp.MustCompile(`^\d{12}$`), "must be a 12-digit AWS account id"),
				},
			},
			"scan_data_stores": schema.BoolAttribute{
				MarkdownDescription: "Whether the spoke also has the data role (`StreamScannerSpokeDataRole`), which lets the hub's scanner sample its " +
					"S3 buckets, DynamoDB tables and RDS databases for sensitive data. Unset is the same as false. Stream Security records it only " +
					"where the feature is available. Changing it acknowledges again in place.",
				Optional: true,
			},
			"data_store_types": schema.SetAttribute{
				MarkdownDescription: "With `scan_data_stores`, which it requires: the store types the data role covers, such as `s3`, `dynamodb`, `rds` and " +
					"`kinesis`. Stream Security checks them and refuses a type it doesn't support. Unset is `s3`, `dynamodb` and `rds`. " +
					"Changing it acknowledges again in place.",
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

func (r *AWSScannerAccessAckResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = providerClient(req.ProviderData, &resp.Diagnostics)
}

func (r *AWSScannerAccessAckResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AWSScannerAccessAckResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.acknowledge(ctx, data, "deployed"); err != nil {
		addAPIError(&resp.Diagnostics, "Unable to acknowledge the scanner access role", err, scannerAccessAckHints(data.HubAccountID.ValueString()))
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// Read keeps the state: the acknowledgement has nothing to read back.
func (r *AWSScannerAccessAckResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
}

// Update acknowledges again, as a change to the data role does.
func (r *AWSScannerAccessAckResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data AWSScannerAccessAckResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.acknowledge(ctx, data, "deployed"); err != nil {
		addAPIError(&resp.Diagnostics, "Unable to acknowledge the scanner access role", err, scannerAccessAckHints(data.HubAccountID.ValueString()))
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AWSScannerAccessAckResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data AWSScannerAccessAckResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.acknowledge(ctx, data, "uninstalled"); err != nil {
		addDeleteError(&resp.Diagnostics, "Unable to acknowledge the scanner access role uninstall", "Scanner access uninstall not recorded",
			err, scannerAccessAckHints(data.HubAccountID.ValueString()), uninstallGoneStatuses)
	}
}

func (r *AWSScannerAccessAckResource) acknowledge(ctx context.Context, data AWSScannerAccessAckResourceModel, status string) error {
	var diags diag.Diagnostics
	storeTypes := setToStrings(ctx, data.DataStoreTypes, &diags)
	if diags.HasError() {
		return fmt.Errorf("reading data_store_types: %s", diags.Errors()[0].Detail())
	}
	// Stream Security records a data role's grant only for the types listed.
	if storeTypes == nil && data.ScanDataStores.ValueBool() {
		storeTypes = []string{"s3", "dynamodb", "rds"}
	}
	sort.Strings(storeTypes)
	return r.client.DoRESTRequest(ctx, http.MethodPut,
		client.AccountsPath(data.HubAccountID.ValueString(), "scanner-access-terraform-acknowledge"),
		scannerAccessAckRequest{
			SpokeCloudAccountID: data.SpokeCloudAccountID.ValueString(), Status: status,
			ScanDataStores: data.ScanDataStores.ValueBoolPointer(), DataStoreTypes: storeTypes,
		}, nil)
}
