package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"terraform-provider-streamsec/internal/client"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

var _ resource.Resource = &AzureConnectionResource{}
var _ resource.ResourceWithConfigure = &AzureConnectionResource{}
var _ resource.ResourceWithValidateConfig = &AzureConnectionResource{}
var _ resource.ResourceWithModifyPlan = &AzureConnectionResource{}
var _ resource.ResourceWithImportState = &AzureConnectionResource{}

const (
	azureScopeSubscriptions = "subscriptions"
	azureRealtimeOwn        = "own"
	azureStepApprove        = "approve"
	azureStepAccess         = "access"
	azureStepInstall        = "install"
	azureStepScan           = "scan"
	azureStepDone           = "done"
	azureAuthStreamApp      = "stream_app"
	azureAuthOwnApp         = "own_app"
)

var azureFixedEntraCategories = []string{"AuditLogs", "SignInLogs"}

var azureConnectionIDPattern = regexp.MustCompile(`^[0-9a-f]{24}$`)

const azureConnectionIDText = "must be a Stream Security connection id: 24 lowercase hexadecimal characters"

var azureEntraCategories = []string{
	"AuditLogs", "SignInLogs", "NonInteractiveUserSignInLogs", "ServicePrincipalSignInLogs", "ManagedIdentitySignInLogs",
	"RiskyUsers", "UserRiskEvents", "RiskyServicePrincipals", "ServicePrincipalRiskEvents", "ADFSSignInLogs",
	"NetworkAccessTrafficLogs", "EnrichedOffice365AuditLogs",
}

const deleteAccountMutation = `
		mutation DeleteAccount($id: ID!) {
			deleteAccount(id: $id)
		}`

func NewAzureConnectionResource() resource.Resource {
	return &AzureConnectionResource{}
}

type AzureConnectionResource struct {
	client *client.Client
}

type AzureConnectionResourceModel struct {
	ID              types.String     `tfsdk:"id"`
	DisplayName     types.String     `tfsdk:"display_name"`
	TenantID        types.String     `tfsdk:"tenant_id"`
	Scope           types.String     `tfsdk:"scope"`
	SubscriptionIDs types.Set        `tfsdk:"subscription_ids"`
	Realtime        types.String     `tfsdk:"realtime"`
	OwnHub          *azureOwnHub     `tfsdk:"own_hub"`
	Entra           *azureEntraModel `tfsdk:"entra"`
	Collector       types.Bool       `tfsdk:"collector"`
	ShortID         types.String     `tfsdk:"short_id"`
	AppID           types.String     `tfsdk:"app_id"`
	ConnectionToken types.String     `tfsdk:"connection_token"`
	CollectorToken  types.String     `tfsdk:"collector_token"`
	Bound           types.Bool       `tfsdk:"bound"`
	SetupStep       types.String     `tfsdk:"setup_step"`
	Timeouts        timeouts.Value   `tfsdk:"timeouts"`
}

type azureOwnHub struct {
	Namespace string `tfsdk:"namespace" json:"namespace"`
	Name      string `tfsdk:"name" json:"name"`
}

type azureEntraModel struct {
	Categories []string   `tfsdk:"categories"`
	FromOwnHub types.Bool `tfsdk:"from_own_hub"`
}

type azureLogs struct {
	Realtime string       `json:"realtime"`
	OwnHub   *azureOwnHub `json:"own_hub"`
	Entra    azureEntra   `json:"entra"`
}

type azureEntra struct {
	On         bool     `json:"on"`
	Categories []string `json:"categories"`
	FromOwnHub bool     `json:"from_own_hub"`
}

type azureConnection struct {
	ID                     string    `json:"_id"`
	DisplayName            string    `json:"display_name"`
	TenantID               string    `json:"tenant_id"`
	CloudAccountID         string    `json:"cloud_account_id"`
	ShortID                string    `json:"short_id"`
	ConnectionToken        string    `json:"connection_token"`
	AppID                  string    `json:"app_id"`
	ClientID               string    `json:"client_id"`
	Scope                  string    `json:"scope"`
	SubscriptionIDs        []string  `json:"subscription_ids"`
	Auth                   string    `json:"auth"`
	SetupStep              string    `json:"setup_step"`
	Bound                  bool      `json:"bound"`
	Access                 azureLogs `json:"access"`
	UnscannedSubscriptions []string  `json:"unscanned_subscriptions"`
	AutoOnboard            *bool     `json:"auto_onboard"`
	TenantSubscriptions    []struct {
		ID string `json:"id"`
	} `json:"tenant_subscriptions"`
	Install struct {
		ManagementGroups []string `json:"management_groups"`
	} `json:"install"`
	Realtime struct {
		Hub struct {
			Collector string `json:"collector"`
		} `json:"hub"`
	} `json:"realtime"`
	PendingChanges map[string]interface{} `json:"pending_changes"`
	Consent        struct {
		Missing []string `json:"missing"`
	} `json:"consent"`
}

type azureConnectionRequest struct {
	DisplayName     string   `json:"display_name"`
	Tenant          string   `json:"tenant"`
	Scope           string   `json:"scope"`
	SubscriptionIDs []string `json:"subscription_ids,omitempty"`
	InstallMethod   string   `json:"install_method"`
}

var azureConnectionCreateHints = statusHints{
	http.StatusForbidden: "Connecting a whole Azure tenant may be off for this workspace, or the token can't make changes" + trialExpiredHint + ".",
	http.StatusConflict: "The tenant is already connected in this workspace or in another one, or has an unfinished connection: " +
		"remove that connection first, then apply again.",
	http.StatusServiceUnavailable: "Stream Security couldn't save the connection: apply again in a minute.",
}

var azureConnectionHints = statusHints{
	http.StatusForbidden: "The token can't change Azure tenant connections, or is read-only" + trialExpiredHint + ".",
}

func (r *AzureConnectionResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_azure_connection"
}

func (r *AzureConnectionResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	attributes := map[string]schema.Attribute{
		"id": schema.StringAttribute{
			MarkdownDescription: "The connection's Stream Security id.",
			Computed:            true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"display_name": schema.StringAttribute{
			MarkdownDescription: "The tenant's name in Stream Security. Changing it replaces the connection before it is bound; " +
				"after the bind it renames the tenant in place.",
			Required:   true,
			Validators: []validator.String{displayNameValidator{}},
		},
		"tenant_id": schema.StringAttribute{
			MarkdownDescription: "The Azure tenant: its id, a GUID, or its primary domain. Changing it replaces the connection, " +
				"unless only its case changes or a domain changes to the same tenant's GUID. A GUID can't change to a domain. " +
				"An imported connection reads it back as the GUID, in lowercase.",
			Required: true,
			PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplaceIf(
				func(ctx context.Context, req planmodifier.StringRequest, resp *stringplanmodifier.RequiresReplaceIfFuncResponse) {
					resp.RequiresReplace = azureTenantChanged(req.PlanValue, req.StateValue)
				},
				"A change of case only doesn't replace the connection.", "A change of case only doesn't replace the connection.",
			)},
			Validators: []validator.String{stringvalidator.LengthBetween(1, 255)},
		},
		"scope": schema.StringAttribute{
			MarkdownDescription: "What the connection covers: `tenant` (the whole tenant), `management_groups` (the management groups " +
				"the install is deployed to) or `subscriptions` (the subscriptions in `subscription_ids`). Changing it replaces the connection.",
			Required:      true,
			PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			Validators:    []validator.String{stringvalidator.OneOf("tenant", "management_groups", azureScopeSubscriptions)},
		},
		"subscription_ids": schema.SetAttribute{
			MarkdownDescription: "The subscriptions a `subscriptions` connection covers, in lowercase: required with that scope, " +
				"refused with the others. " +
				"Changing them replaces the connection before it is bound. Once it is bound they can't change: a subscriptions connection " +
				"adds subscriptions with their install, as in the console's wizard, so create a new connection instead.",
			ElementType: types.StringType,
			Optional:    true,
			Validators: []validator.Set{
				setvalidator.SizeAtLeast(1),
				setvalidator.ValueStringsAre(stringvalidator.RegexMatches(azureSubscriptionPattern, "must be an Azure subscription id, in lowercase")),
			},
		},
		"collector": schema.BoolAttribute{
			MarkdownDescription: "Whether to read the connection's events token into `collector_token`, for an events collector. " +
				"Defaults to `false`; turning it on later reads the token without replacing the connection.",
			Optional: true,
			Computed: true,
			Default:  booldefault.StaticBool(false),
		},
		"short_id": schema.StringAttribute{
			MarkdownDescription: "The connection's short id, which names its install in Azure.",
			Computed:            true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"app_id": schema.StringAttribute{
			MarkdownDescription: "The client id of Stream Security's app for the workspace, which the tenant approves.",
			Computed:            true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"connection_token": schema.StringAttribute{
			MarkdownDescription: "The code Stream Security matches an install record to its connection with. Not a credential: anyone with Reader on the scope can read it.",
			Computed:            true,
			Sensitive:           true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"collector_token": schema.StringAttribute{
			MarkdownDescription: "The connection's events token, for an events collector; empty while `collector` is `false`.",
			Computed:            true,
			Sensitive:           true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"bound": schema.BoolAttribute{
			MarkdownDescription: "Whether Stream Security found the install and the tenant is connected.",
			Computed:            true,
			PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
		},
		"setup_step": schema.StringAttribute{
			MarkdownDescription: "The connection's step in Stream Security: `approve`, `access`, `install`, `scan` or `done`.",
			Computed:            true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Connects an Azure tenant to Stream Security: the whole tenant, some of its management groups, or some of its " +
			"subscriptions. Creating it starts the connection; `streamsec_azure_connection_ack` finishes it once the install in Azure exists. " +
			"Destroying it discards an unfinished connection, or removes a connected tenant from Stream Security and waits until it is gone; " +
			"so does replacing it, after a change to `tenant_id` or `scope`.",
		Attributes: azureLogsAttributes(attributes, "Before the connection is bound it is only kept in state (`streamsec_azure_connection_ack` "+
			"sends it); after the bind, a change is saved in Stream Security until Azure has it."),
		Blocks: map[string]schema.Block{
			"timeouts": timeouts.Block(ctx, timeouts.Opts{
				Delete: true,
				DeleteDescription: "How long destroying a connected tenant waits for Stream Security to remove it, as a duration such as `45m`. " +
					"Defaults to `30m`.",
			}),
		},
	}
}

func azureLogsAttributes(attributes map[string]schema.Attribute, applied string) map[string]schema.Attribute {
	attributes["realtime"] = schema.StringAttribute{
		MarkdownDescription: "Where Stream Security reads real-time events from: `stream` (the Event Hub the install creates), " +
			"`own` (your Event Hub, `own_hub`) or `off`. " + applied,
		Required:   true,
		Validators: []validator.String{stringvalidator.OneOf("stream", azureRealtimeOwn, "off")},
	}
	attributes["own_hub"] = schema.SingleNestedAttribute{
		MarkdownDescription: "Your Event Hub; required when `realtime` is `own`. " + applied,
		Optional:            true,
		Attributes: map[string]schema.Attribute{
			"namespace": schema.StringAttribute{
				MarkdownDescription: "The Event Hubs namespace.",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The Event Hub's name.",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
		},
	}
	attributes["entra"] = schema.SingleNestedAttribute{
		MarkdownDescription: "The Microsoft Entra ID logs Stream Security reads; unset turns them off. " + applied,
		Optional:            true,
		Attributes: map[string]schema.Attribute{
			"categories": schema.ListAttribute{
				MarkdownDescription: "The Entra log categories, sent to Stream Security as given: any of `" +
					strings.Join(azureEntraCategories, "`, `") + "`. Stream Security always reads `AuditLogs` and `SignInLogs`, listed or not.",
				ElementType: types.StringType,
				Required:    true,
				Validators:  []validator.List{listvalidator.ValueStringsAre(stringvalidator.OneOf(azureEntraCategories...))},
			},
			"from_own_hub": schema.BoolAttribute{
				MarkdownDescription: "Whether the Entra logs come through your Event Hub (`own_hub`). Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
		},
	}
	return attributes
}

func (r *AzureConnectionResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var scope types.String
	var subscriptionIDs types.Set
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("scope"), &scope)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("subscription_ids"), &subscriptionIDs)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateAzureLogs(ctx, req.Config, &resp.Diagnostics)
	if scope.IsNull() || scope.IsUnknown() {
		return
	}
	if scope.ValueString() == azureScopeSubscriptions && subscriptionIDs.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("subscription_ids"), "Missing subscription_ids",
			`subscription_ids is required when scope is "subscriptions": the subscriptions the connection covers.`)
	}
	if scope.ValueString() != azureScopeSubscriptions && !subscriptionIDs.IsNull() && !subscriptionIDs.IsUnknown() {
		resp.Diagnostics.AddAttributeError(path.Root("subscription_ids"), "Unexpected subscription_ids",
			fmt.Sprintf(`subscription_ids goes with scope "subscriptions" only: a %q connection covers what its install covers.`, scope.ValueString()))
	}
}

func validateAzureLogs(ctx context.Context, config tfsdk.Config, diags *diag.Diagnostics) {
	var realtime types.String
	var ownHub types.Object
	diags.Append(config.GetAttribute(ctx, path.Root("realtime"), &realtime)...)
	diags.Append(config.GetAttribute(ctx, path.Root("own_hub"), &ownHub)...)
	if diags.HasError() {
		return
	}
	if realtime.ValueString() == azureRealtimeOwn && ownHub.IsNull() {
		diags.AddAttributeError(path.Root("own_hub"), "Missing own_hub",
			`own_hub is required when realtime is "own": the Event Hubs namespace and Event Hub Stream Security reads the events from.`)
	}
}

func (r *AzureConnectionResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var prior AzureConnectionResourceModel
	var tenantID types.String
	var subscriptionIDs types.Set
	var collector types.Bool
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("tenant_id"), &tenantID)...)
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("subscription_ids"), &subscriptionIDs)...)
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("collector"), &collector)...)
	replacing := azureTenantChanged(tenantID, prior.TenantID) ||
		planChanges(ctx, req.Plan, req.State, &resp.Diagnostics, "scope")
	renamed := planChanges(ctx, req.Plan, req.State, &resp.Diagnostics, "display_name")
	logsChanged := planChanges(ctx, req.Plan, req.State, &resp.Diagnostics, "realtime", "own_hub", "entra")
	if resp.Diagnostics.HasError() {
		return
	}

	if azureTenantFormChanged(tenantID, prior.TenantID) {
		if azureObjectIDPattern.MatchString(prior.TenantID.ValueString()) {
			resp.Diagnostics.AddAttributeError(path.Root("tenant_id"), "tenant_id can't change from the tenant's GUID to a domain",
				fmt.Sprintf("Terraform can't tell whether %q is this connection's tenant. To keep the connection, set tenant_id to %q. "+
					"To connect another tenant, set tenant_id to that tenant's GUID.", tenantID.ValueString(), prior.TenantID.ValueString()))
			return
		}
		if r.client != nil {
			conn, err := getAzureConnection(ctx, r.client, prior.ID.ValueString())
			if err != nil && !hasStatus(err, http.StatusNotFound) {
				addAPIError(&resp.Diagnostics, "Unable to read the Azure connection", err, azureConnectionHints)
				return
			}
			if !strings.EqualFold(conn.tenant(), tenantID.ValueString()) {
				replacing = true
				resp.RequiresReplace = append(resp.RequiresReplace, path.Root("tenant_id"))
			}
		}
	}

	subscriptionsChanged := !subscriptionIDs.Equal(prior.SubscriptionIDs)
	bound := prior.Bound.ValueBool()
	if !bound && !replacing && (renamed || subscriptionsChanged || logsChanged) && r.client != nil {
		conn, err := getAzureConnection(ctx, r.client, prior.ID.ValueString())
		if err != nil && !hasStatus(err, http.StatusNotFound) {
			addAPIError(&resp.Diagnostics, "Unable to read the Azure connection", err, azureConnectionHints)
			return
		}
		if conn.Bound {
			bound = true
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("bound"), true)...)
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("setup_step"), conn.SetupStep)...)
		}
	}

	if renamed && !bound {
		resp.RequiresReplace = append(resp.RequiresReplace, path.Root("display_name"))
	}

	if subscriptionsChanged {
		switch {
		case !bound || replacing:
			resp.RequiresReplace = append(resp.RequiresReplace, path.Root("subscription_ids"))
		case knownSet(subscriptionIDs):
			resp.Diagnostics.AddAttributeError(path.Root("subscription_ids"), "subscription_ids can't change after the connection is bound",
				"A subscriptions connection adds subscriptions with their install, as in the console's wizard. "+
					"To cover other subscriptions, create a new connection.")
			return
		}
	}

	if !collector.Equal(prior.Collector) {
		token := types.StringUnknown()
		if !collector.IsUnknown() && !collector.ValueBool() {
			token = types.StringValue("")
		}
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("collector_token"), token)...)
	}
}

func azureTenantChanged(planned, prior types.String) bool {
	return !strings.EqualFold(planned.ValueString(), prior.ValueString()) && !azureTenantFormChanged(planned, prior)
}

func azureTenantFormChanged(planned, prior types.String) bool {
	return !planned.IsUnknown() &&
		azureObjectIDPattern.MatchString(planned.ValueString()) != azureObjectIDPattern.MatchString(prior.ValueString())
}

func planChanges(ctx context.Context, plan tfsdk.Plan, state tfsdk.State, diags *diag.Diagnostics, names ...string) bool {
	changed := false
	for _, name := range names {
		var planned, prior attr.Value
		diags.Append(plan.GetAttribute(ctx, path.Root(name), &planned)...)
		diags.Append(state.GetAttribute(ctx, path.Root(name), &prior)...)
		changed = changed || planned == nil || !planned.Equal(prior)
	}
	return changed
}

func knownSet(set types.Set) bool {
	if set.IsUnknown() {
		return false
	}
	for _, element := range set.Elements() {
		if element.IsUnknown() {
			return false
		}
	}
	return true
}

type displayNameValidator struct{}

func (v displayNameValidator) Description(ctx context.Context) string {
	return "must not be blank, nor start or end with a space"
}

func (v displayNameValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v displayNameValidator) ValidateString(ctx context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	name := req.ConfigValue.ValueString()
	if name == "" || strings.TrimFunc(name, strippedByStream) != name {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid display_name",
			fmt.Sprintf("display_name %s: Stream Security strips the spaces around a name, got %q.", v.Description(ctx), name))
	}
}

func strippedByStream(r rune) bool {
	return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
}

func (r *AzureConnectionResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = providerClient(req.ProviderData, &resp.Diagnostics)
}

func (r *AzureConnectionResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AzureConnectionResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var conn azureConnection
	err := r.client.DoRESTRequest(ctx, http.MethodPost, client.AzureTenantsPath(), azureConnectionRequest{
		DisplayName:     data.DisplayName.ValueString(),
		Tenant:          data.TenantID.ValueString(),
		Scope:           data.Scope.ValueString(),
		SubscriptionIDs: sortedSetValues(data.SubscriptionIDs),
		InstallMethod:   "terraform",
	}, &conn)
	if err != nil {
		var apiErr *client.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict && apiErr.ID != "" {
			err = fmt.Errorf("%w (connection %s)", err, apiErr.ID)
		}
		addAPIError(&resp.Diagnostics, "Unable to connect the Azure tenant", err, azureConnectionCreateHints)
		return
	}
	data.ID = types.StringValue(conn.ID)
	data.refresh(conn)
	data.CollectorToken = types.StringValue("")

	if data.Collector.ValueBool() {
		token, err := r.collectorToken(ctx, conn.ID)
		if err != nil {
			resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
			addAPIError(&resp.Diagnostics, "Unable to read the Azure connection's events token", err, azureConnectionHints)
			return
		}
		data.CollectorToken = types.StringValue(token)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AzureConnectionResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data AzureConnectionResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	conn, err := getAzureConnection(ctx, r.client, data.ID.ValueString())
	if hasStatus(err, http.StatusNotFound) {
		tflog.Info(ctx, "Azure connection is gone from Stream Security, removing it from state", map[string]interface{}{"id": data.ID.ValueString()})
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Unable to read the Azure connection", err, azureConnectionHints)
		return
	}
	if data.TenantID.IsNull() {
		data.TenantID = types.StringValue(conn.tenant())
		data.Scope = types.StringValue(conn.Scope)
		data.SubscriptionIDs = types.SetNull(types.StringType)
		if len(conn.SubscriptionIDs) > 0 {
			data.SubscriptionIDs = stringSetValue(conn.SubscriptionIDs)
		}
		data.Realtime, data.OwnHub, data.Entra = azureLogsModel(conn.Access)
		data.Collector = types.BoolValue(conn.Realtime.Hub.Collector != "")
		data.CollectorToken = types.StringValue("")
		if data.Collector.ValueBool() {
			token, err := r.collectorToken(ctx, data.ID.ValueString())
			if err != nil {
				addAPIError(&resp.Diagnostics, "Unable to read the Azure connection's events token", err, azureConnectionHints)
				return
			}
			data.CollectorToken = types.StringValue(token)
		}
	}
	data.DisplayName = answeredOrKept(data.DisplayName, conn.DisplayName)
	data.refresh(conn)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AzureConnectionResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importAzureConnection(ctx, "id", req, resp)
}

func importAzureConnection(ctx context.Context, attribute string, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if !azureConnectionIDPattern.MatchString(req.ID) {
		resp.Diagnostics.AddError("Invalid import ID", fmt.Sprintf("The import ID %s, got %q.", azureConnectionIDText, req.ID))
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root(attribute), req, resp)
}

func (r *AzureConnectionResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior AzureConnectionResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := prior.ID.ValueString()
	if plan.AppID.IsUnknown() {
		plan.AppID = prior.AppID
	}

	if plan.Bound.ValueBool() && !plan.SubscriptionIDs.Equal(prior.SubscriptionIDs) {
		resp.Diagnostics.AddAttributeError(path.Root("subscription_ids"), "subscription_ids can't change after the connection is bound",
			"A subscriptions connection adds subscriptions with their install, as in the console's wizard. "+
				"To cover other subscriptions, create a new connection.")
		return
	}

	if plan.Bound.ValueBool() && !plan.DisplayName.Equal(prior.DisplayName) {
		name := map[string]string{"display_name": plan.DisplayName.ValueString()}
		if err := r.client.DoRESTRequest(ctx, http.MethodPut, client.AzureTenantsPath(id, "name"), name, nil); err != nil {
			addAPIError(&resp.Diagnostics, "Unable to rename the Azure tenant", err, azureConnectionHints)
			return
		}
	}

	if !plan.Collector.ValueBool() {
		plan.CollectorToken = types.StringValue("")
	} else if !prior.Collector.ValueBool() {
		token, err := r.collectorToken(ctx, id)
		if err != nil {
			addAPIError(&resp.Diagnostics, "Unable to read the Azure connection's events token", err, azureConnectionHints)
			return
		}
		plan.CollectorToken = types.StringValue(token)
	}

	changes := azureLogChanges(prior.logs(), plan.logs())
	bound := plan.Bound.ValueBool()
	if !bound && len(changes) > 0 {
		conn, err := getAzureConnection(ctx, r.client, id)
		if err != nil && !hasStatus(err, http.StatusNotFound) {
			addAPIError(&resp.Diagnostics, "Unable to read the Azure connection", err, azureConnectionHints)
			return
		}
		bound = conn.Bound
	}
	if bound && len(changes) > 0 {
		err := r.client.DoRESTRequest(ctx, http.MethodPut, client.AzureTenantsPath(id, "changes"), changes, nil)
		if err != nil {
			addAPIError(&resp.Diagnostics, "Unable to save the Azure connection's logs change", err, azureConnectionHints)
			return
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *AzureConnectionResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data AzureConnectionResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	timeout, diags := data.Timeouts.Delete(ctx, azureConnectionTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	id := data.ID.ValueString()

	conn, err := getAzureConnection(ctx, r.client, id)
	if hasStatus(err, http.StatusNotFound) {
		return
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Unable to read the Azure connection", err, azureConnectionHints)
		return
	}
	if !conn.Bound {
		discardErr := r.client.DoRESTRequest(ctx, http.MethodDelete, client.AzureTenantsPath(id), nil, nil)
		if discardErr == nil || hasStatus(discardErr, http.StatusNotFound) {
			return
		}
		if hasStatus(discardErr, http.StatusConflict) {
			conn, err = getAzureConnection(ctx, r.client, id)
			if hasStatus(err, http.StatusNotFound) {
				return
			}
		}
		if err != nil || !conn.Bound {
			addAPIError(&resp.Diagnostics, "Unable to discard the Azure connection", discardErr, azureConnectionHints)
			return
		}
	}
	if err := r.removeTenant(ctx, id); err != nil {
		resp.Diagnostics.AddError("Unable to remove the Azure tenant", fmt.Sprintf("Removing connection %s from Stream Security: %s", id, err))
	}
}

func (r *AzureConnectionResource) removeTenant(ctx context.Context, id string) error {
	_, err := r.client.DoRequestContext(ctx, deleteAccountMutation, map[string]interface{}{"id": id})
	if err != nil && !strings.Contains(err.Error(), "already in deleting procedure") {
		return err
	}
	err = pollAzure(ctx, func() (bool, error) {
		_, err := getAzureConnection(ctx, r.client, id)
		if hasStatus(err, http.StatusNotFound) {
			return true, nil
		}
		tflog.Debug(ctx, "Waiting for Stream Security to remove the tenant", map[string]interface{}{"id": id})
		return false, err
	})
	if timedOut(ctx, err) {
		return errors.New("timed out waiting for Stream Security to finish removing the tenant. Apply again once it is gone")
	}
	return err
}

func (r *AzureConnectionResource) collectorToken(ctx context.Context, id string) (string, error) {
	var answer struct {
		Token string `json:"token"`
	}
	if err := r.client.DoRESTRequest(ctx, http.MethodGet, client.AzureTenantsPath(id, "collector"), nil, &answer); err != nil {
		return "", err
	}
	return answer.Token, nil
}

func (data *AzureConnectionResourceModel) refresh(conn azureConnection) {
	data.Bound = types.BoolValue(conn.Bound)
	data.SetupStep = types.StringValue(conn.SetupStep)
	data.ShortID = answeredOrKept(data.ShortID, conn.ShortID)
	data.AppID = answeredOrKept(data.AppID, conn.AppID)
	data.ConnectionToken = answeredOrKept(data.ConnectionToken, conn.ConnectionToken)
}

func answeredOrKept(current types.String, answered string) types.String {
	if answered == "" && !current.IsUnknown() {
		return current
	}
	return types.StringValue(answered)
}

func (data AzureConnectionResourceModel) logs() azureLogs {
	return azureLogsOf(data.Realtime, data.OwnHub, data.Entra)
}

func azureLogsOf(realtime types.String, ownHub *azureOwnHub, entra *azureEntraModel) azureLogs {
	logs := azureLogs{Realtime: realtime.ValueString(), OwnHub: ownHub, Entra: azureEntra{Categories: []string{}}}
	if entra != nil {
		logs.Entra = azureEntra{On: true, Categories: append([]string{}, entra.Categories...), FromOwnHub: entra.FromOwnHub.ValueBool()}
	}
	return logs
}

func azureLogChanges(prior, next azureLogs) map[string]interface{} {
	changes := map[string]interface{}{}
	if prior.Realtime != next.Realtime {
		changes["realtime"] = next.Realtime
	}
	if !reflect.DeepEqual(prior.OwnHub, next.OwnHub) {
		changes["own_hub"] = next.OwnHub
	}
	if !reflect.DeepEqual(normalizedEntra(prior.Entra), normalizedEntra(next.Entra)) {
		changes["entra"] = next.Entra
	}
	return changes
}

func normalizedEntra(entra azureEntra) azureEntra {
	if !entra.On {
		return entra
	}
	categories := append([]string{}, azureFixedEntraCategories...)
	for _, category := range entra.Categories {
		if !slices.Contains(categories, category) {
			categories = append(categories, category)
		}
	}
	slices.Sort(categories[len(azureFixedEntraCategories):])
	entra.Categories = categories
	return entra
}

func azureLogsModel(access azureLogs) (types.String, *azureOwnHub, *azureEntraModel) {
	var entra *azureEntraModel
	if access.Entra.On {
		entra = &azureEntraModel{Categories: append([]string{}, access.Entra.Categories...), FromOwnHub: types.BoolValue(access.Entra.FromOwnHub)}
	}
	return types.StringValue(access.Realtime), access.OwnHub, entra
}

func getAzureConnection(ctx context.Context, c *client.Client, id string) (azureConnection, error) {
	var conn azureConnection
	err := c.DoRESTRequest(ctx, http.MethodGet, client.AzureTenantsPath(id), nil, &conn)
	return conn, err
}

func (conn azureConnection) tenant() string {
	if conn.CloudAccountID == "" {
		return conn.TenantID
	}
	return conn.CloudAccountID
}

func sortedSetValues(set types.Set) []string {
	values := []string{}
	for _, element := range set.Elements() {
		if value, ok := element.(types.String); ok {
			values = append(values, value.ValueString())
		}
	}
	sort.Strings(values)
	return values
}

func stringSetValue(values []string) types.Set {
	elements := make([]attr.Value, len(values))
	for i, value := range values {
		elements[i] = types.StringValue(value)
	}
	return types.SetValueMust(types.StringType, elements)
}
