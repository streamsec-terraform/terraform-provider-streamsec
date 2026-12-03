package provider

import (
	"context"
	"errors"
	"fmt"
	"terraform-provider-streamsec/internal/client"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ resource.Resource = &AWSLogSourceInstallAckResource{}

func NewAWSLogSourceInstallAckResource() resource.Resource {
	return &AWSLogSourceInstallAckResource{}
}

type AWSLogSourceInstallAckResource struct {
	client *client.Client
}

type AWSLogSourceInstallAckResourceModel struct {
	ID             types.String `tfsdk:"id"`
	LogSourceID    types.String `tfsdk:"log_source_id"`
	Triggers       types.Map    `tfsdk:"triggers"`
	TimeoutMinutes types.Int64  `tfsdk:"timeout_minutes"`
	StackStatus    types.String `tfsdk:"stack_status"`
}

func (r *AWSLogSourceInstallAckResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aws_log_source_install_ack"
}

func (r *AWSLogSourceInstallAckResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Waits until Stream reads the CloudFormation stack of an AWS log source as installed. Runs again when `triggers` changes. Delete does nothing.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "The ID of the log source.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"log_source_id": schema.StringAttribute{
				Description:   "The ID of the `streamsec_aws_log_source` resource.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"triggers": schema.MapAttribute{
				Description: "Values that run the wait again when they change, for example the stack parameters.",
				ElementType: types.StringType,
				Optional:    true,
			},
			"timeout_minutes": schema.Int64Attribute{
				Description: "Minutes to wait for the install.",
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(30),
				Validators:  []validator.Int64{int64validator.AtLeast(1)},
			},
			"stack_status": schema.StringAttribute{
				Description: "The CloudFormation status of the stack at the end of the wait. `unknown` when Stream could not read the stack, `found_in_inventory` when it sees the StackSet's stacks but cannot read the StackSet: both with a warning.",
				Computed:    true,
			},
		},
	}
}

func (r *AWSLogSourceInstallAckResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

// ackGrace is how many reads in a row may fail or answer "unknown" before the wait stops.
const ackGrace = 3

func (r *AWSLogSourceInstallAckResource) wait(ctx context.Context, data *AWSLogSourceInstallAckResourceModel, diags *diag.Diagnostics) {
	api := logSourceAPI{r.client}
	id := data.LogSourceID.ValueString()
	timeout := time.Duration(data.TimeoutMinutes.ValueInt64()) * orgTimeoutUnit

	status := "not found"
	var warning string
	failures, unknowns := 0, 0
	err := waitFor(ctx, timeout, orgPollInterval, func() (bool, error) {
		ans, err := api.readStack(ctx, id)
		if err != nil {
			var apiErr *client.APIError
			if failures++; failures < ackGrace && (!errors.As(err, &apiErr) || apiErr.StatusCode >= 500) {
				return false, nil
			}
			return false, err
		}
		failures = 0
		if ans.State == "unknown" {
			if unknowns++; unknowns < ackGrace {
				return false, nil
			}
			status = "unknown"
			warning = "Stream could not read the stack, so the install is not checked. Check the stack in AWS."
			return true, nil
		}
		unknowns = 0
		if ans.State == "found" && ans.Stack == nil {
			status = "found_in_inventory"
			warning = "Stream sees the StackSet's stacks in its inventory but cannot read the StackSet, so the install is not checked."
			return true, nil
		}
		if ans.State != "found" {
			status = "not found"
			return false, nil
		}
		st := ans.Stack
		status = st.Status
		if st.StackState == "failed" {
			failure := status
			if st.Failure != nil && *st.Failure != "" {
				failure = *st.Failure
			}
			return false, fmt.Errorf("the stack failed: %s", failure)
		}
		// null instances: Stream could not read them yet.
		allAdded := st.Instances != nil
		for _, in := range st.Instances {
			switch in.State {
			case "failed":
				reason := ""
				if in.Reason != nil {
					reason = *in.Reason
				}
				return false, fmt.Errorf("the stack set instance in %s failed: %s", in.Region, reason)
			case "added":
			default:
				allAdded = false
			}
		}
		return st.StackState == "installed" && allAdded, nil
	})
	if err != nil {
		diags.AddError("The install of the log source is not done",
			fmt.Sprintf("log source %s: %s (stack status %q)", id, err, status))
		return
	}
	if warning != "" {
		diags.AddWarning("The install of the log source is not checked", fmt.Sprintf("log source %s: %s", id, warning))
	}
	data.ID = types.StringValue(id)
	data.StackStatus = types.StringValue(status)
}

func (r *AWSLogSourceInstallAckResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AWSLogSourceInstallAckResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.wait(ctx, &data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AWSLogSourceInstallAckResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data AWSLogSourceInstallAckResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.wait(ctx, &data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AWSLogSourceInstallAckResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
}

func (r *AWSLogSourceInstallAckResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
}
