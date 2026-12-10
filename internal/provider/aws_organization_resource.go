package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"terraform-provider-streamsec/internal/client"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ resource.Resource = &AWSOrganizationResource{}
var _ resource.ResourceWithModifyPlan = &AWSOrganizationResource{}
var _ resource.ResourceWithImportState = &AWSOrganizationResource{}

func NewAWSOrganizationResource() resource.Resource {
	return &AWSOrganizationResource{}
}

type AWSOrganizationResource struct {
	client *client.Client
}

type AWSOrganizationResourceModel struct {
	ID                   types.String `tfsdk:"id"`
	DisplayName          types.String `tfsdk:"display_name"`
	ManagementAccountID  types.String `tfsdk:"management_account_id"`
	StackRegion          types.String `tfsdk:"stack_region"`
	ManagementCollector  types.Bool   `tfsdk:"management_collector"`
	RegionsToSkip        types.Set    `tfsdk:"regions_to_skip"`
	Suffix               types.String `tfsdk:"suffix"`
	RoleName             types.String `tfsdk:"role_name"`
	ExternalID           types.String `tfsdk:"external_id"`
	CollectionToken      types.String `tfsdk:"collection_token"`
	StreamAccountID      types.String `tfsdk:"stream_account_id"`
	StreamAPIURL         types.String `tfsdk:"stream_api_url"`
	CFTBucketName        types.String `tfsdk:"cft_bucket_name"`
	ArtifactBucketPrefix types.String `tfsdk:"artifact_bucket_prefix"`
	Status               types.String `tfsdk:"status"`
}

func (r *AWSOrganizationResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aws_organization"
}

func computedOnce(description string) schema.StringAttribute {
	return schema.StringAttribute{
		Description:   description,
		Computed:      true,
		PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
	}
}

func (r *AWSOrganizationResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "An AWS organization connected to Stream Security. Stream cannot change `display_name`, `management_account_id`, `stack_region` or `management_collector` after creation, and import is refused: the collection token cannot be read back.",
		Attributes: map[string]schema.Attribute{
			"id":                    computedOnce("The internal ID of the organization."),
			"display_name":          schema.StringAttribute{Description: "The display name. Fixed at creation.", Required: true},
			"management_account_id": schema.StringAttribute{Description: "The AWS management account ID. Fixed at creation.", Required: true},
			"stack_region":          schema.StringAttribute{Description: "The region of the access stack. Fixed at creation.", Required: true},
			"management_collector": schema.BoolAttribute{
				Description: "Collect data from the management account. Fixed at creation.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
			},
			"regions_to_skip": schema.SetAttribute{
				Description: "Regions the collectors skip.",
				Optional:    true,
				ElementType: types.StringType,
			},
			"suffix":      computedOnce("The suffix of the stack names."),
			"role_name":   computedOnce("The name of the IAM role Stream assumes."),
			"external_id": computedOnce("The external ID of the IAM role."),
			"collection_token": schema.StringAttribute{
				Description:   "The collection token for the install stack.",
				Computed:      true,
				Sensitive:     true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"stream_account_id":      computedOnce("The Stream AWS account ID."),
			"stream_api_url":         computedOnce("The Stream API URL for the stacks."),
			"cft_bucket_name":        computedOnce("The bucket with the CloudFormation templates."),
			"artifact_bucket_prefix": computedOnce("The prefix of the artifact buckets."),
			"status": schema.StringAttribute{
				Description: "The status of the organization in Stream.",
				Computed:    true,
			},
		},
	}
}

func (r *AWSOrganizationResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *client.Client, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}
	r.client = c
}

// ModifyPlan refuses a change to the attributes Stream cannot change: a replace would delete the organization.
func (r *AWSOrganizationResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var state, plan AWSOrganizationResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// An unknown planned value is not a change: Terraform calls ModifyPlan again at apply with the known value.
	refuse := func(name string, planned, prior attr.Value) {
		if !planned.IsUnknown() && !planned.Equal(prior) {
			resp.Diagnostics.AddAttributeError(path.Root(name), "Attribute cannot change",
				fmt.Sprintf("Stream has no API to change %s after the organization is created. Replacing the resource would delete the organization.", name))
		}
	}
	refuse("display_name", plan.DisplayName, state.DisplayName)
	refuse("management_account_id", plan.ManagementAccountID, state.ManagementAccountID)
	refuse("stack_region", plan.StackRegion, state.StackRegion)
	refuse("management_collector", plan.ManagementCollector, state.ManagementCollector)
}

func setToStrings(ctx context.Context, set types.Set, diags *diag.Diagnostics) []string {
	var out []string
	if !set.IsNull() && !set.IsUnknown() {
		diags.Append(set.ElementsAs(ctx, &out, false)...)
	}
	return out
}

func isStatus(err error, status int) bool {
	var apiErr *client.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == status
}

func (r *AWSOrganizationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AWSOrganizationResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	skip := setToStrings(ctx, data.RegionsToSkip, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	api := orgAPI{r.client}
	rec, err := api.create(ctx, data.DisplayName.ValueString(), data.ManagementAccountID.ValueString(),
		data.StackRegion.ValueString(), data.ManagementCollector.ValueBool(), skip)
	if err != nil {
		if isStatus(err, http.StatusConflict) {
			resp.Diagnostics.AddError("AWS organization already connected",
				fmt.Sprintf("Management account %s is already connected to Stream, or is still being removed: %s", data.ManagementAccountID.ValueString(), err))
			return
		}
		resp.Diagnostics.AddError("Error creating the AWS organization", err.Error())
		return
	}

	var values stackValues
	if rec.StackLink == "" {
		err = errors.New("the API token needs full access: the answer has no stack link")
	} else {
		values, err = parseStackLink(rec.StackLink)
	}
	if err != nil {
		detail := err.Error()
		if delErr := api.delete(ctx, rec.ID, false); delErr != nil {
			detail += fmt.Sprintf("; deleting the new organization %s also failed: %s. Terraform keeps its ID and deletes it at the next apply.", rec.ID, delErr)
			// Keep the ID in state (tainted), so the next apply deletes the organization instead of leaving it unmanaged.
			data.ID = types.StringValue(rec.ID)
			for _, v := range []*types.String{&data.DisplayName, &data.StackRegion, &data.Suffix, &data.RoleName, &data.ExternalID, &data.CollectionToken,
				&data.StreamAccountID, &data.StreamAPIURL, &data.CFTBucketName, &data.ArtifactBucketPrefix, &data.Status} {
				if v.IsUnknown() {
					*v = types.StringNull()
				}
			}
			resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
		}
		resp.Diagnostics.AddError("Error reading the AWS organization stack values", detail)
		return
	}

	data.ID = types.StringValue(rec.ID)
	data.Status = types.StringValue(rec.Status)
	data.RoleName = types.StringValue(rec.RoleName)
	data.Suffix = types.StringValue(values.Suffix)
	data.ExternalID = types.StringValue(values.ExternalID)
	data.CollectionToken = types.StringValue(values.CollectionToken)
	data.StreamAccountID = types.StringValue(values.StreamAccountID)
	data.StreamAPIURL = types.StringValue(values.StreamAPIURL)
	data.CFTBucketName = types.StringValue(values.CFTBucketName)
	data.ArtifactBucketPrefix = types.StringValue(values.ArtifactBucketPrefix)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AWSOrganizationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data AWSOrganizationResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	rec, err := orgAPI{r.client}.get(ctx, data.ID.ValueString())
	if err != nil {
		if isStatus(err, http.StatusNotFound) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Error reading the AWS organization", err.Error())
		return
	}
	data.Status = types.StringValue(rec.Status)
	if rec.RoleName != "" {
		data.RoleName = types.StringValue(rec.RoleName)
	}
	// A change in Stream shows as a difference; null and empty are the same.
	if rec.RegionsToSkip != nil && !sameStrings(setToStrings(ctx, data.RegionsToSkip, &resp.Diagnostics), *rec.RegionsToSkip) {
		set, diags := types.SetValueFrom(ctx, types.StringType, *rec.RegionsToSkip)
		resp.Diagnostics.Append(diags...)
		data.RegionsToSkip = set
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AWSOrganizationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state AWSOrganizationResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !plan.RegionsToSkip.Equal(state.RegionsToSkip) {
		skip := setToStrings(ctx, plan.RegionsToSkip, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
		rec, err := orgAPI{r.client}.saveRegionsToSkip(ctx, state.ID.ValueString(), skip)
		if err != nil {
			resp.Diagnostics.AddError("Error saving the regions to skip", err.Error())
			return
		}
		if rec.Status != "" {
			plan.Status = types.StringValue(rec.Status)
		}
	}
	if plan.Status.IsUnknown() {
		plan.Status = state.Status
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *AWSOrganizationResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data AWSOrganizationResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := data.ID.ValueString()
	api := orgAPI{r.client}
	if err := api.delete(ctx, id, true); err != nil {
		if isStatus(err, http.StatusNotFound) {
			return
		}
		resp.Diagnostics.AddError("Error deleting the AWS organization", err.Error())
		return
	}
	var retry streamRetry
	err := waitFor(ctx, 30*orgTimeoutUnit, orgPollInterval*2, func() (bool, error) {
		orgs, err := api.list(ctx)
		if again, err := retry.check(err); again || err != nil {
			return false, err
		}
		for _, o := range orgs {
			if o.ID == id {
				return false, nil
			}
		}
		return true, nil
	})
	if err != nil {
		resp.Diagnostics.AddError("The AWS organization is not removed yet",
			fmt.Sprintf("removal continues in Stream; run destroy again later (a new organization for the same management account gets 409 until then): %s", err))
	}
}

func (r *AWSOrganizationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.AddError("Import is not supported",
		"Stream does not return the collection token again, so an imported organization would break every collector on the next apply. Organizations made in the Stream UI stay managed there.")
}
