package provider

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"terraform-provider-streamsec/internal/client"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ resource.Resource = &AWSOrganizationInstallAckResource{}
var _ resource.ResourceWithValidateConfig = &AWSOrganizationInstallAckResource{}

func NewAWSOrganizationInstallAckResource() resource.Resource {
	return &AWSOrganizationInstallAckResource{}
}

type AWSOrganizationInstallAckResource struct {
	client *client.Client
}

type AWSOrganizationInstallAckResourceModel struct {
	ID                    types.String `tfsdk:"id"`
	OrganizationID        types.String `tfsdk:"organization_id"`
	InstallStackID        types.String `tfsdk:"install_stack_id"`
	InstallParametersHash types.String `tfsdk:"install_parameters_hash"`
	TimeoutMinutes        types.Int64  `tfsdk:"timeout_minutes"`
	MemberCount           types.Int64  `tfsdk:"member_count"`
	ScannedAccountCount   types.Int64  `tfsdk:"scanned_account_count"`
	TemplateUpdates       types.List   `tfsdk:"template_updates"`
	IncludedAccountIDs    types.List   `tfsdk:"included_account_ids"`
	ExcludedAccountIDs    types.List   `tfsdk:"excluded_account_ids"`
	AutoOnboard           types.Bool   `tfsdk:"auto_onboard"`
}

var templateUpdateType = types.ObjectType{AttrTypes: map[string]attr.Type{
	"stack":       types.StringType,
	"retry_token": types.StringType,
}}

var retryTokenPattern = regexp.MustCompile(`rev-[0-9a-f]+`)

func (r *AWSOrganizationInstallAckResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aws_organization_install_ack"
}

func (r *AWSOrganizationInstallAckResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Waits until Stream sees the install stack of the AWS organization as done, makes Stream apply any pending change, and shows the counts and the template updates. Runs again when `install_stack_id` or `install_parameters_hash` changes. Delete does nothing.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "Set when the first install is done, then the same: pass it to `wait_for` of the log source modules.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"organization_id": schema.StringAttribute{
				Description:   "The ID of the `streamsec_aws_organization` resource. Changing it replaces the resource.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"install_stack_id": schema.StringAttribute{
				Description: "The ID of the install CloudFormation stack.",
				Required:    true,
			},
			"install_parameters_hash": schema.StringAttribute{
				Description: "A hash of the install stack parameters. A stack update keeps its ID, so a new hash runs the wait again.",
				Required:    true,
			},
			"timeout_minutes": schema.Int64Attribute{
				Description: "Minutes to wait for the install and for a pending change.",
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(60),
				Validators:  []validator.Int64{int64validator.AtLeast(1)},
			},
			"auto_onboard": schema.BoolAttribute{
				Description: "Set it, with `included_account_ids` and `excluded_account_ids`, to the values of `streamsec_aws_organization_connect`. Stream selects every account an added organizational unit brings, whatever the lists say: with a list set, the accounts it leaves out are unselected again after the pending change.",
				Optional:    true,
			},
			"included_account_ids": schema.ListAttribute{
				Description: "See `auto_onboard`.",
				Optional:    true,
				ElementType: types.StringType,
			},
			"excluded_account_ids": schema.ListAttribute{
				Description: "See `auto_onboard`.",
				Optional:    true,
				ElementType: types.StringType,
			},
			"member_count": schema.Int64Attribute{
				Description: "The number of member accounts in the AWS organization.",
				Computed:    true,
			},
			"scanned_account_count": schema.Int64Attribute{
				Description: "The number of accounts Stream scans.",
				Computed:    true,
			},
			"template_updates": schema.ListNestedAttribute{
				Description: "Template updates available. Set `retry_token` of the module to the value to take one. A `retry_token` change updates both stacks (access and install).",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"stack":       schema.StringAttribute{Computed: true, Description: "The stack with an update."},
						"retry_token": schema.StringAttribute{Computed: true, Description: "The `rev-<revision>` value to set."},
					},
				},
			},
		},
	}
}

func (r *AWSOrganizationInstallAckResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *AWSOrganizationInstallAckResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var included, excluded types.List
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("included_account_ids"), &included)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("excluded_account_ids"), &excluded)...)
	if !resp.Diagnostics.HasError() && len(included.Elements()) > 0 && len(excluded.Elements()) > 0 {
		resp.Diagnostics.AddAttributeError(path.Root("excluded_account_ids"), "Conflicting account lists",
			"Set either included_account_ids or excluded_account_ids, not both.")
	}
}

// setCounts copies the counts and template updates of a record into the model.
func (m *AWSOrganizationInstallAckResourceModel) setCounts(rec orgRecord, diags *diag.Diagnostics) {
	m.MemberCount = types.Int64Value(rec.MemberCount)
	m.ScannedAccountCount = types.Int64Value(rec.ScannedAccountCount)
	elems := make([]attr.Value, 0, len(rec.TemplateUpdates))
	for _, u := range rec.TemplateUpdates {
		obj, d := types.ObjectValue(templateUpdateType.AttrTypes, map[string]attr.Value{
			"stack":       types.StringValue(u.Stack),
			"retry_token": types.StringValue(retryTokenPattern.FindString(u.Command)),
		})
		diags.Append(d...)
		elems = append(elems, obj)
	}
	list, d := types.ListValue(templateUpdateType, elems)
	diags.Append(d...)
	m.TemplateUpdates = list
}

// wait runs the install wait and then the pending-change wait on one timeout budget.
func (r *AWSOrganizationInstallAckResource) wait(ctx context.Context, data *AWSOrganizationInstallAckResourceModel, diags *diag.Diagnostics) {
	api := orgAPI{r.client}
	id := data.OrganizationID.ValueString()
	timeout := time.Duration(data.TimeoutMinutes.ValueInt64()) * orgTimeoutUnit
	deadline := time.Now().Add(timeout)
	// Checked before any call, so a wrong configuration changes nothing (the lists may be known only at apply).
	included := listToStrings(ctx, data.IncludedAccountIDs, diags)
	excluded := listToStrings(ctx, data.ExcludedAccountIDs, diags)
	if diags.HasError() {
		return
	}
	if len(included) > 0 && len(excluded) > 0 {
		diags.AddError("Conflicting account lists", "Set either included_account_ids or excluded_account_ids, not both.")
		return
	}
	limited := len(included) > 0 || len(excluded) > 0

	var last orgRecord
	var verifyRetry streamRetry
	err := waitFor(ctx, timeout, orgPollInterval, func() (bool, error) {
		rec, err := api.verify(ctx, id)
		if again, err := verifyRetry.check(err); again || err != nil {
			return false, err
		}
		last = rec
		status := rec.InstallStackStatus
		if strings.HasSuffix(status, "_FAILED") || strings.Contains(status, "ROLLBACK") {
			return false, fmt.Errorf("the install stack is in status %s: read its events in CloudFormation", status)
		}
		return rec.InstallDoneAt != "" && (status == "CREATE_COMPLETE" || status == "UPDATE_COMPLETE"), nil
	})
	if err != nil {
		diags.AddError("The install of the AWS organization is not done",
			fmt.Sprintf("organization %s: %s (install stack status %q)", id, err, last.InstallStackStatus))
		return
	}

	started := false
	hard := false
	var got orgRecord
	var getRetry, syncRetry streamRetry
	err = waitFor(ctx, time.Until(deadline), orgPollInterval, func() (bool, error) {
		rec, err := api.get(ctx, id)
		if again, err := getRetry.check(err); again || err != nil {
			hard = err != nil
			return false, err
		}
		got = rec
		if rec.PendingChange == nil {
			return true, nil
		}
		if !started {
			started, err = api.sync(ctx, id)
			if again, err := syncRetry.check(err); again || err != nil {
				hard = err != nil
				return false, err
			}
		}
		return false, nil
	})
	if err != nil && (hard || ctx.Err() != nil) {
		diags.AddError("Error applying the pending change", fmt.Sprintf("organization %s: %s", id, err))
		return
	}
	if err != nil && limited {
		// Stream selects the added OU's accounts when it applies the change later: an error, so the next apply
		// runs this again (the state keeps the old hash).
		diags.AddError("A change is still pending",
			fmt.Sprintf("organization %s still has a pending change after %s. Apply again to unselect the accounts the account lists leave out.", id, timeout))
		return
	}
	if err != nil {
		diags.AddWarning("A change is still pending",
			fmt.Sprintf("organization %s still has a pending change after %s. Stream applies it at the next hourly sync.", id, timeout))
	}
	if err == nil && !started {
		// Stream reads a new RetryToken only at the hourly sync: ask for one sync, one attempt.
		// The install is done, so a failure here is a warning and the state is still saved.
		// With account lists a failure is an error: a change this sync finds would select an added OU's accounts
		// after the unselect, so the next apply runs this again.
		report := diags.AddWarning
		if limited {
			report = diags.AddError
		}
		if _, serr := api.sync(ctx, id); serr != nil {
			report("Could not start a sync", fmt.Sprintf("organization %s: %s. Stream syncs at the next hourly sync.", id, serr))
		} else if refreshed, gerr := api.get(ctx, id); gerr != nil {
			report("Could not refresh the organization", fmt.Sprintf("organization %s: %s", id, gerr))
		} else {
			got = refreshed
			if refreshed.PendingChange != nil && limited {
				// The sync found a change: Stream selects an added OU's accounts when it applies it, after this.
				diags.AddError("A change is still pending",
					fmt.Sprintf("organization %s has a new pending change. Apply again to unselect the accounts the account lists leave out.", id))
				return
			}
		}
	}
	if diags.HasError() {
		return
	}
	if limited {
		// A sync still running (the one asked for, or one already running) can apply a change after the unselect:
		// wait until none runs, then check again for a pending change.
		var settleRetry streamRetry
		serr := waitFor(ctx, time.Until(deadline), orgPollInterval, func() (bool, error) {
			rec, err := api.get(ctx, id)
			if again, err := settleRetry.check(err); again || err != nil {
				return false, err
			}
			got = rec
			return !rec.Syncing, nil
		})
		if serr == nil && got.PendingChange != nil {
			serr = fmt.Errorf("it has a new pending change")
		}
		if serr != nil {
			diags.AddError("A sync is not done",
				fmt.Sprintf("organization %s: %s. Apply again to unselect the accounts the account lists leave out.", id, serr))
			return
		}
	}
	if limited {
		// The change is applied, and Stream selected every account an added OU brings: unselect again the
		// accounts the lists leave out. Only unselect, so an account that joined with auto_onboard off stays out.
		connect := AWSOrganizationConnectResource{client: r.client}
		_, unticked, _, _, serr := connect.selection(ctx, id, included, excluded)
		if serr == nil {
			// auto_onboard unset: keep the organization's setting (included_account_ids always sends false).
			auto := data.AutoOnboard.ValueBool()
			if data.AutoOnboard.IsNull() && len(included) == 0 {
				if got.AutoOnboard == nil {
					serr = fmt.Errorf("Stream did not return auto_onboard: set auto_onboard")
				} else {
					auto = *got.AutoOnboard
				}
			}
			if serr == nil {
				_, serr = api.saveSelection(ctx, id, nil, unticked, auto && len(included) == 0, false)
			}
			if serr == nil {
				// The counts after the unselect.
				if refreshed, gerr := api.get(ctx, id); gerr != nil {
					diags.AddWarning("Could not refresh the organization", fmt.Sprintf("organization %s: %s", id, gerr))
				} else {
					got = refreshed
				}
			}
		}
		if serr != nil {
			diags.AddError("Error saving the account selection", fmt.Sprintf("organization %s: %s", id, serr))
			return
		}
	}
	data.setCounts(got, diags)
}

func (r *AWSOrganizationInstallAckResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AWSOrganizationInstallAckResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.wait(ctx, &data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if data.ID.IsUnknown() || data.ID.IsNull() {
		data.ID = data.OrganizationID
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AWSOrganizationInstallAckResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data AWSOrganizationInstallAckResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.wait(ctx, &data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if data.ID.IsUnknown() || data.ID.IsNull() {
		data.ID = data.OrganizationID
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AWSOrganizationInstallAckResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data AWSOrganizationInstallAckResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	rec, err := orgAPI{r.client}.get(ctx, data.OrganizationID.ValueString())
	if err != nil {
		if isStatus(err, http.StatusNotFound) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Error reading the AWS organization", err.Error())
		return
	}
	data.setCounts(rec, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	// State from before id existed: set it on refresh, so a later update keeps it known.
	if data.ID.IsNull() {
		data.ID = data.OrganizationID
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AWSOrganizationInstallAckResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
}
