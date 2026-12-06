package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// stackTokenMasked is how CloudFormation returns a NoEcho parameter, and so what the AWS provider keeps in state.
const stackTokenMasked = "****"

var (
	_ resource.Resource               = &AWSStackTokenResource{}
	_ resource.ResourceWithModifyPlan = &AWSStackTokenResource{}
)

func NewAWSStackTokenResource() resource.Resource {
	return &AWSStackTokenResource{}
}

// AWSStackTokenResource gives the value of a NoEcho stack parameter for aws_cloudformation_stack.
// The AWS provider reads a NoEcho parameter back as ****, and sends the planned value on every update.
// `parameter` is the real value when the stack is created or another stack input changes (so the update
// carries the real value), and **** otherwise (so the stack has no diff and **** never reaches AWS).
type AWSStackTokenResource struct{}

type AWSStackTokenResourceModel struct {
	ID        types.String `tfsdk:"id"`
	Value     types.String `tfsdk:"value"`
	Triggers  types.Map    `tfsdk:"triggers"`
	Parameter types.String `tfsdk:"parameter"`
}

func (r *AWSStackTokenResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aws_stack_token"
}

func (r *AWSStackTokenResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Gives a NoEcho token parameter to `aws_cloudformation_stack` without a diff in every plan. " +
			"`parameter` is the real token when the stack is created or a value in `triggers` changes, and `****` otherwise. " +
			"Put every other stack input that can update the stack (parameters, template URL, tags) in `triggers`. No API calls.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "Always `stack-token`.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"value": schema.StringAttribute{
				Description: "The real token.",
				Required:    true,
				Sensitive:   true,
			},
			"triggers": schema.MapAttribute{
				Description: "Every other input of the stack. A change gives the real token to the stack update.",
				ElementType: types.StringType,
				Optional:    true,
			},
			"parameter": schema.StringAttribute{
				Description: "The value for the stack parameter.",
				Computed:    true,
				Sensitive:   true,
			},
		},
	}
}

func (r *AWSStackTokenResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var plan AWSStackTokenResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.Parameter = plan.Value
	if !req.State.Raw.IsNull() {
		var state AWSStackTokenResourceModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		if resp.Diagnostics.HasError() {
			return
		}
		// Unknown values are never equal, so an unknown input also gives the real token.
		if plan.Value.Equal(state.Value) && plan.Triggers.Equal(state.Triggers) {
			plan.Parameter = state.Parameter
		}
	}
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

func (r *AWSStackTokenResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AWSStackTokenResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	data.ID = types.StringValue("stack-token")
	data.Parameter = data.Value
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AWSStackTokenResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data AWSStackTokenResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	data.Parameter = data.Value
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// Read keeps state as the AWS provider keeps the stack after a refresh: the token masked.
func (r *AWSStackTokenResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data AWSStackTokenResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !data.Parameter.IsNull() {
		data.Parameter = types.StringValue(stackTokenMasked)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AWSStackTokenResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
}
