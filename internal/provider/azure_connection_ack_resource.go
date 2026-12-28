package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"terraform-provider-streamsec/internal/client"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

var _ resource.Resource = &AzureConnectionAckResource{}
var _ resource.ResourceWithConfigure = &AzureConnectionAckResource{}
var _ resource.ResourceWithValidateConfig = &AzureConnectionAckResource{}
var _ resource.ResourceWithModifyPlan = &AzureConnectionAckResource{}
var _ resource.ResourceWithImportState = &AzureConnectionAckResource{}

const azureConnectionTimeout = 30 * time.Minute

var azureConnectionPollInterval = 15 * time.Second

const azureSyncingText = "Stream is syncing this tenant."

const azureSecretRefusedText = "Azure didn’t accept this secret"

const azureAppUnknownText = "No app with this client ID"

const azureCouldNotCheckText = "Stream couldn’t check the secret"

var azureSecretPropagation = 3 * time.Minute

var azureGroupPropagation = 10 * time.Minute

var azureGroupPollInterval = time.Minute

func NewAzureConnectionAckResource() resource.Resource {
	return &AzureConnectionAckResource{}
}

type AzureConnectionAckResource struct {
	client *client.Client
}

type AzureConnectionAckResourceModel struct {
	ConnectionID            types.String     `tfsdk:"connection_id"`
	OwnAppClientID          types.String     `tfsdk:"own_app_client_id"`
	OwnAppClientSecret      types.String     `tfsdk:"own_app_client_secret"`
	Realtime                types.String     `tfsdk:"realtime"`
	OwnHub                  *azureOwnHub     `tfsdk:"own_hub"`
	Entra                   *azureEntraModel `tfsdk:"entra"`
	ManagementGroups        types.Set        `tfsdk:"management_groups"`
	ExcludedSubscriptionIDs types.Set        `tfsdk:"excluded_subscription_ids"`
	AutoOnboard             types.Bool       `tfsdk:"auto_onboard"`
	Bound                   types.Bool       `tfsdk:"bound"`
	SetupStep               types.String     `tfsdk:"setup_step"`
	Timeouts                timeouts.Value   `tfsdk:"timeouts"`
}

type azureOwnAppRequest struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

type azureSecretRequest struct {
	ClientSecret string `json:"client_secret"`
}

type azureSelectionRequest struct {
	UntickedSubscriptionIDs []string `json:"unticked_subscription_ids"`
	AutoOnboard             bool     `json:"auto_onboard"`
}

type azureSubscriptionsRequest struct {
	UntickedSubscriptionIDs     []string `json:"unticked_subscription_ids"`
	AutoOnboard                 bool     `json:"auto_onboard"`
	SeenUntickedSubscriptionIDs []string `json:"seen_unticked_subscription_ids"`
}

type azureConsentAnswer struct {
	State      string          `json:"state"`
	Connection azureConnection `json:"connection"`
}

type azureVerifyAnswer struct {
	State       string            `json:"state"`
	Deployments []azureDeployment `json:"deployments"`
	Error       string            `json:"error"`
	Connection  azureConnection   `json:"connection"`
}

type azureDeployment struct {
	Group          string `json:"group"`
	SubscriptionID string `json:"subscription_id"`
	Name           string `json:"name"`
	State          string `json:"state"`
	CorrelationID  string `json:"correlation_id"`
}

func (r *AzureConnectionAckResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_azure_connection_ack"
}

func (r *AzureConnectionAckResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	attributes := map[string]schema.Attribute{
		"connection_id": schema.StringAttribute{
			MarkdownDescription: "The connection's Stream Security id (`streamsec_azure_connection.<name>.id`). Changing it replaces the resource.",
			Required:            true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			Validators:          []validator.String{stringvalidator.RegexMatches(azureConnectionIDPattern, azureConnectionIDText)},
		},
		"own_app_client_id": schema.StringAttribute{
			MarkdownDescription: "The client id of your own app registration, for Stream Security to sign in with instead of its app. " +
				"Set with `own_app_client_secret`, or neither. It can't change once the connection is bound.",
			Optional: true,
			Validators: []validator.String{
				stringvalidator.RegexMatches(azureObjectIDPattern, "must be the app registration's client id, a GUID"),
				stringvalidator.AlsoRequires(path.MatchRoot("own_app_client_secret")),
			},
		},
		"own_app_client_secret": schema.StringAttribute{
			MarkdownDescription: "A client secret's value of your own app registration. Set with `own_app_client_id`, or neither. " +
				"After the bind, a new secret is saved in place: Stream Security signs in with it before saving it. " +
				"A secret or app Azure doesn't know yet is tried again for 3 minutes, so a wrong secret takes that long to fail.",
			Optional:  true,
			Sensitive: true,
			Validators: []validator.String{
				stringvalidator.LengthAtLeast(1),
				stringvalidator.AlsoRequires(path.MatchRoot("own_app_client_id")),
			},
		},
		"management_groups": schema.SetAttribute{
			MarkdownDescription: "The management groups the install is deployed to, for a `management_groups` connection. " +
				"After the bind, a removed group is removed from the connection, and an added group is listed by Stream Security's " +
				"next tenant sync once its install has succeeded. When every group Stream Security lists is removed, the update first " +
				"waits up to 10 minutes for it to list an added group.",
			ElementType: types.StringType,
			Optional:    true,
			Validators:  []validator.Set{setvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
		},
		"excluded_subscription_ids": schema.SetAttribute{
			MarkdownDescription: "The subscriptions Stream Security doesn't scan, in lowercase, for a `tenant` or `management_groups` connection. " +
				"Defaults to an empty set.",
			ElementType: types.StringType,
			Optional:    true,
			Computed:    true,
			Default:     setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{})),
			Validators: []validator.Set{
				setvalidator.ValueStringsAre(stringvalidator.RegexMatches(azureSubscriptionPattern, "must be an Azure subscription id, in lowercase")),
			},
		},
		"auto_onboard": schema.BoolAttribute{
			MarkdownDescription: "Whether Stream Security scans the subscriptions later created in the tenant or its management groups, " +
				"for a `tenant` or `management_groups` connection. Defaults to `true`. While it is `false`, Terraform leaves the subscriptions Stream Security holds back as they are.",
			Optional: true,
			Computed: true,
			Default:  booldefault.StaticBool(true),
		},
		"bound": schema.BoolAttribute{
			MarkdownDescription: "Whether the tenant is connected: always `true` once the resource is created.",
			Computed:            true,
			PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
		},
		"setup_step": schema.StringAttribute{
			MarkdownDescription: "The connection's step in Stream Security: always `done` once the resource is created.",
			Computed:            true,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Finishes a `streamsec_azure_connection` once its install in Azure exists, as the console's wizard does. " +
			"It signs in with Stream Security's app, waiting until the app's Microsoft Graph permissions are granted, or with your own app; " +
			"saves the logs settings; waits until Stream Security finds the install in Azure and connects the tenant; then saves which " +
			"subscriptions Stream Security scans. An apply that stopped midway continues from the connection's current step. " +
			"Destroying it changes nothing in Stream Security. A finished connection can be imported by its connection id; " +
			"its own app's secret can't be read back, so the first apply after the import saves it again.",
		Attributes: azureLogsAttributes(attributes, "The same value as on `streamsec_azure_connection`: it is sent to Stream Security "+
			"before the install is checked, and after the bind a change makes Stream Security check Azure for it."),
		Blocks: map[string]schema.Block{
			"timeouts": timeouts.Block(ctx, timeouts.Opts{
				Create: true,
				Update: true,
				CreateDescription: "How long creating waits for the sign-in and the install, as a duration such as `45m`. " +
					"Defaults to `30m`.",
				UpdateDescription: "How long an update waits for Stream Security, as a duration such as `10m`. Defaults to `30m`.",
			}),
		},
	}
}

func (r *AzureConnectionAckResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	validateAzureLogs(ctx, req.Config, &resp.Diagnostics)
}

func (r *AzureConnectionAckResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var connectionID, priorConnectionID, clientID, priorClientID types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("connection_id"), &connectionID)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("connection_id"), &priorConnectionID)...)
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("own_app_client_id"), &clientID)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("own_app_client_id"), &priorClientID)...)
	if resp.Diagnostics.HasError() || connectionID.IsUnknown() || !connectionID.Equal(priorConnectionID) ||
		clientID.IsUnknown() || priorClientID.IsUnknown() {
		return
	}
	if !sameClientID(clientID, priorClientID) {
		addOwnAppChangeError(&resp.Diagnostics)
	}
}

func sameClientID(a, b types.String) bool {
	return a.IsNull() == b.IsNull() && strings.EqualFold(a.ValueString(), b.ValueString())
}

func addOwnAppChangeError(diags *diag.Diagnostics) {
	diags.AddAttributeError(path.Root("own_app_client_id"), "The own app can't change after the connection is bound",
		"Stream Security signs in to a connected tenant with the app it was connected with.")
}

func (r *AzureConnectionAckResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = providerClient(req.ProviderData, &resp.Diagnostics)
}

func (r *AzureConnectionAckResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AzureConnectionAckResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	timeout, diags := data.Timeouts.Create(ctx, azureConnectionTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := r.connect(ctx, data)
	if err == nil && len(conn.PendingChanges) > 0 {
		err = r.checkAzure(ctx, data.ConnectionID.ValueString(), "changed logs")
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Unable to connect the Azure tenant", err, azureConnectionHints)
		return
	}
	data.Bound = types.BoolValue(conn.Bound)
	data.SetupStep = types.StringValue(conn.SetupStep)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AzureConnectionAckResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data AzureConnectionAckResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	conn, err := getAzureConnection(ctx, r.client, data.ConnectionID.ValueString())
	if hasStatus(err, http.StatusNotFound) {
		tflog.Info(ctx, "Azure connection is gone from Stream Security, removing its acknowledgement from state",
			map[string]interface{}{"connection_id": data.ConnectionID.ValueString()})
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Unable to read the Azure connection", err, azureConnectionHints)
		return
	}
	if data.Realtime.IsNull() {
		if conn.SetupStep != azureStepDone {
			resp.Diagnostics.AddError("Unable to import the Azure connection's acknowledgement", fmt.Sprintf(
				"Connection %s isn't finished yet (setup step %q): create streamsec_azure_connection_ack for it instead of importing it.",
				data.ConnectionID.ValueString(), conn.SetupStep))
			return
		}
		data.imported(conn)
	}
	data.Bound = types.BoolValue(conn.Bound)
	data.SetupStep = types.StringValue(conn.SetupStep)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AzureConnectionAckResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importAzureConnection(ctx, "connection_id", req, resp)
}

func (r *AzureConnectionAckResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior AzureConnectionAckResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	timeout, diags := plan.Timeouts.Update(ctx, azureConnectionTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if !sameClientID(plan.OwnAppClientID, prior.OwnAppClientID) {
		addOwnAppChangeError(&resp.Diagnostics)
		return
	}
	if err := r.applyChanges(ctx, prior, plan); err != nil {
		addAPIError(&resp.Diagnostics, "Unable to update the Azure connection", err, azureConnectionHints)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *AzureConnectionAckResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
}

func (r *AzureConnectionAckResource) connect(ctx context.Context, data AzureConnectionAckResourceModel) (azureConnection, error) {
	id := data.ConnectionID.ValueString()
	conn, err := getAzureConnection(ctx, r.client, id)
	if err != nil {
		return conn, fmt.Errorf("reading connection %s: %w", id, err)
	}
	if err := data.checkSubscriptionSettings(conn); err != nil {
		return conn, err
	}
	ownApp := data.auth() == azureAuthOwnApp
	secretSent := false
	if !conn.Bound && conn.SetupStep == azureStepApprove {
		if conn, err = r.signIn(ctx, data); err != nil {
			return conn, err
		}
		secretSent = ownApp
	}
	if conn.Auth != data.auth() {
		return conn, fmt.Errorf("connection %s already signs in with %s and is past the approve step, where the sign-in is chosen: "+
			"set the own app as it was, or replace the connection", id, conn.Auth)
	}
	if ownApp && !secretSent && !conn.Bound && conn.SetupStep == azureStepAccess {
		if conn, err = r.checkOwnApp(ctx, data); err != nil {
			return conn, err
		}
		secretSent = true
	}
	clientID := data.OwnAppClientID
	if ownApp && !secretSent && conn.ClientID != "" && !clientID.IsUnknown() && !strings.EqualFold(conn.ClientID, clientID.ValueString()) {
		return conn, fmt.Errorf("connection %s signs in with own app %s, not %s, and is past the step where the app can change: "+
			"set own_app_client_id to %s, or replace the connection", id, conn.ClientID, clientID.ValueString(), conn.ClientID)
	}
	if !conn.Bound && conn.SetupStep == azureStepAccess && conn.Auth == azureAuthStreamApp && len(conn.Consent.Missing) > 0 {
		if conn, err = r.awaitConsent(ctx, id); err != nil {
			return conn, err
		}
	}
	if !conn.Bound && (conn.SetupStep == azureStepAccess || conn.SetupStep == azureStepInstall) {
		if conn, err = r.install(ctx, data); err != nil {
			return conn, err
		}
	}
	if !conn.Bound {
		return conn, fmt.Errorf("connection %s is at setup step %q, which Terraform can't continue", id, conn.SetupStep)
	}
	if ownApp && !secretSent {
		if err := r.saveSecret(ctx, id, data.OwnAppClientSecret.ValueString()); err != nil {
			return conn, err
		}
	}
	if conn.SetupStep != azureStepScan {
		return r.reconcileSubscriptions(ctx, data, conn)
	}
	if conn.Scope == azureScopeSubscriptions {
		return r.awaitVerified(ctx, id, func(c azureConnection) bool { return c.SetupStep == azureStepDone }, errors.New(
			"timed out waiting for Stream Security to start scanning the connection's subscriptions. "+
				"Check that their installs finished in Azure, then apply again"))
	}
	if len(conn.TenantSubscriptions) == 0 {
		conn, err = r.awaitVerified(ctx, id, func(c azureConnection) bool { return len(c.TenantSubscriptions) > 0 }, errors.New(
			"timed out waiting for Stream Security to list the tenant's subscriptions; Azure can take some minutes to apply "+
				"the install's role assignments. Apply again later"))
		if err != nil {
			return conn, err
		}
	}
	return r.saveSelection(ctx, data)
}

func (r *AzureConnectionAckResource) signIn(ctx context.Context, data AzureConnectionAckResourceModel) (azureConnection, error) {
	id := data.ConnectionID.ValueString()
	ownApp := data.auth() == azureAuthOwnApp
	var conn azureConnection
	err := r.client.DoRESTRequest(ctx, http.MethodPut, client.AzureTenantsPath(id, "sign-in"), map[string]bool{"own_app": ownApp}, &conn)
	if err != nil {
		return conn, fmt.Errorf("choosing how Stream Security signs in to the tenant: %w", err)
	}
	if !ownApp {
		return r.awaitConsent(ctx, id)
	}
	return r.checkOwnApp(ctx, data)
}

func (r *AzureConnectionAckResource) checkOwnApp(ctx context.Context, data AzureConnectionAckResourceModel) (azureConnection, error) {
	secret := data.OwnAppClientSecret.ValueString()
	var conn azureConnection
	err := retrySecret(ctx, func() error {
		return r.client.DoRESTRequest(ctx, http.MethodPost, client.AzureTenantsPath(data.ConnectionID.ValueString(), "own-app"),
			azureOwnAppRequest{ClientID: data.OwnAppClientID.ValueString(), ClientSecret: secret}, &conn, secret)
	})
	if err != nil {
		return conn, redacted(fmt.Errorf("checking the own app's sign-in: %w", err), secret)
	}
	return conn, nil
}

func (r *AzureConnectionAckResource) saveSecret(ctx context.Context, id, secret string) error {
	err := retrySecret(ctx, func() error {
		return r.client.DoRESTRequest(ctx, http.MethodPut, client.AzureTenantsPath(id, "secret"), azureSecretRequest{ClientSecret: secret}, nil, secret)
	})
	if err != nil {
		return redacted(fmt.Errorf("saving the own app's secret: %w", err), secret)
	}
	return nil
}

func (r *AzureConnectionAckResource) checkAzure(ctx context.Context, id, what string) error {
	err := retryAzure(ctx, func() error {
		return r.client.DoRESTRequest(ctx, http.MethodPost, client.AzureTenantsPath(id, "check"), nil, nil)
	})
	if err != nil {
		return fmt.Errorf("checking the %s in Azure: %w", what, err)
	}
	return nil
}

func (r *AzureConnectionAckResource) awaitConsent(ctx context.Context, id string) (azureConnection, error) {
	var last azureConsentAnswer
	err := pollAzure(ctx, func() (bool, error) {
		var answer azureConsentAnswer
		if err := r.client.DoRESTRequest(ctx, http.MethodPost, client.AzureTenantsPath(id, "verify-consent"), nil, &answer); err != nil {
			return false, fmt.Errorf("checking that Stream Security's app is approved in the tenant: %w", err)
		}
		last = answer
		tflog.Debug(ctx, "Waiting for Stream Security's app to be approved", map[string]interface{}{
			"connection_id": id, "state": answer.State, "missing": answer.Connection.Consent.Missing,
		})
		return answer.State == "approved" && len(answer.Connection.Consent.Missing) == 0, nil
	})
	if timedOut(ctx, err) {
		return last.Connection, consentTimeoutError(last)
	}
	return last.Connection, err
}

func (r *AzureConnectionAckResource) install(ctx context.Context, data AzureConnectionAckResourceModel) (azureConnection, error) {
	id := data.ConnectionID.ValueString()
	var conn azureConnection
	if err := r.client.DoRESTRequest(ctx, http.MethodPut, client.AzureTenantsPath(id, "logs"), data.logs(), &conn); err != nil {
		return conn, fmt.Errorf("saving the logs Stream Security reads: %w", err)
	}
	var last azureVerifyAnswer
	err := pollAzure(ctx, func() (bool, error) {
		var answer azureVerifyAnswer
		if err := r.client.DoRESTRequest(ctx, http.MethodPost, client.AzureTenantsPath(id, "verify"), nil, &answer); err != nil {
			return false, fmt.Errorf("checking the install in Azure: %w", err)
		}
		last = answer
		tflog.Debug(ctx, "Waiting for Stream Security to find the install", map[string]interface{}{"connection_id": id, "state": answer.State})
		if answer.State == "failed" {
			return false, installFailedError(answer)
		}
		return answer.State == "bound", nil
	})
	if timedOut(ctx, err) {
		return last.Connection, installTimeoutError(last)
	}
	return last.Connection, err
}

func (r *AzureConnectionAckResource) reconcileSubscriptions(ctx context.Context, data AzureConnectionAckResourceModel, conn azureConnection) (azureConnection, error) {
	autoOnboard := conn.AutoOnboard == nil || *conn.AutoOnboard
	if conn.Scope == azureScopeSubscriptions || conn.SetupStep != azureStepDone ||
		(stringSetValue(conn.UnscannedSubscriptions).Equal(data.ExcludedSubscriptionIDs) && autoOnboard == data.AutoOnboard.ValueBool()) {
		return conn, nil
	}
	err := retryAzure(ctx, func() error {
		return r.client.DoRESTRequest(ctx, http.MethodPut, client.AzureTenantsPath(data.ConnectionID.ValueString(), "subscriptions"), azureSubscriptionsRequest{
			UntickedSubscriptionIDs:     sortedSetValues(data.ExcludedSubscriptionIDs),
			AutoOnboard:                 data.AutoOnboard.ValueBool(),
			SeenUntickedSubscriptionIDs: seenUnticked(conn, data.AutoOnboard.ValueBool(), sortedSetValues(data.ExcludedSubscriptionIDs)),
		}, nil)
	})
	if err != nil {
		return conn, fmt.Errorf("changing which subscriptions Stream Security scans: %w", err)
	}
	return conn, nil
}

func (r *AzureConnectionAckResource) awaitVerified(ctx context.Context, id string, ready func(azureConnection) bool, timeoutErr error) (azureConnection, error) {
	var last azureConnection
	err := pollAzure(ctx, func() (bool, error) {
		var answer azureVerifyAnswer
		if err := r.client.DoRESTRequest(ctx, http.MethodPost, client.AzureTenantsPath(id, "verify"), nil, &answer); err != nil {
			return false, fmt.Errorf("checking the connection in Azure: %w", err)
		}
		last = answer.Connection
		tflog.Debug(ctx, "Waiting for Stream Security to finish the connection", map[string]interface{}{
			"connection_id": id, "setup_step": last.SetupStep, "subscriptions": len(last.TenantSubscriptions),
		})
		return ready(last), nil
	})
	if timedOut(ctx, err) {
		return last, timeoutErr
	}
	return last, err
}

func (r *AzureConnectionAckResource) saveSelection(ctx context.Context, data AzureConnectionAckResourceModel) (azureConnection, error) {
	var conn azureConnection
	err := r.client.DoRESTRequest(ctx, http.MethodPut, client.AzureTenantsPath(data.ConnectionID.ValueString(), "selection"),
		azureSelectionRequest{
			UntickedSubscriptionIDs: sortedSetValues(data.ExcludedSubscriptionIDs),
			AutoOnboard:             data.AutoOnboard.ValueBool(),
		}, &conn)
	if err != nil {
		return conn, fmt.Errorf("saving which subscriptions Stream Security scans: %w", err)
	}
	return conn, nil
}

func (r *AzureConnectionAckResource) applyChanges(ctx context.Context, prior, plan AzureConnectionAckResourceModel) error {
	id := plan.ConnectionID.ValueString()
	subscriptionsChanged := !plan.ExcludedSubscriptionIDs.Equal(prior.ExcludedSubscriptionIDs) || !plan.AutoOnboard.Equal(prior.AutoOnboard)
	if subscriptionsChanged {
		conn, err := getAzureConnection(ctx, r.client, id)
		if err != nil {
			return fmt.Errorf("reading connection %s: %w", id, err)
		}
		if err := plan.checkSubscriptionSettings(conn); err != nil {
			return err
		}
	}
	if !plan.OwnAppClientSecret.Equal(prior.OwnAppClientSecret) {
		if err := r.saveSecret(ctx, id, plan.OwnAppClientSecret.ValueString()); err != nil {
			return err
		}
	}
	if len(azureLogChanges(prior.logs(), plan.logs())) > 0 {
		if err := r.checkAzure(ctx, id, "changed logs"); err != nil {
			return err
		}
	}
	var removed []string
	if !plan.ManagementGroups.IsNull() {
		removed = difference(sortedSetValues(prior.ManagementGroups), sortedSetValues(plan.ManagementGroups))
	}
	if !subscriptionsChanged && len(removed) == 0 {
		return nil
	}
	conn, err := getAzureConnection(ctx, r.client, id)
	if err != nil {
		return fmt.Errorf("reading connection %s: %w", id, err)
	}
	if subscriptionsChanged {
		seen := seenUnticked(conn, plan.AutoOnboard.ValueBool(), append(sortedSetValues(prior.ExcludedSubscriptionIDs), sortedSetValues(plan.ExcludedSubscriptionIDs)...))
		err := retryAzure(ctx, func() error {
			return r.client.DoRESTRequest(ctx, http.MethodPut, client.AzureTenantsPath(id, "subscriptions"), azureSubscriptionsRequest{
				UntickedSubscriptionIDs:     sortedSetValues(plan.ExcludedSubscriptionIDs),
				AutoOnboard:                 plan.AutoOnboard.ValueBool(),
				SeenUntickedSubscriptionIDs: seen,
			}, nil)
		})
		if err != nil {
			return fmt.Errorf("changing which subscriptions Stream Security scans: %w", err)
		}
	}
	held := intersection(conn.Install.ManagementGroups, removed)
	added := difference(sortedSetValues(plan.ManagementGroups), held)
	if len(held) > 0 && len(held) == len(conn.Install.ManagementGroups) && len(added) > 0 {
		if conn, err = r.awaitGroupsListed(ctx, id, added); err != nil {
			return err
		}
		held = intersection(conn.Install.ManagementGroups, removed)
	}
	if len(held) > 0 {
		err := retryAzure(ctx, func() error {
			return r.client.DoRESTRequest(ctx, http.MethodPost, client.AzureTenantsPath(id, "groups", "remove"),
				map[string][]string{"management_groups": held}, nil)
		})
		if err != nil {
			return fmt.Errorf("removing management groups %s: %w", strings.Join(held, ", "), err)
		}
	}
	return nil
}

func (r *AzureConnectionAckResource) awaitGroupsListed(ctx context.Context, id string, added []string) (azureConnection, error) {
	wait, cancel := context.WithTimeout(ctx, azureGroupPropagation)
	defer cancel()
	var conn azureConnection
	err := pollAzureEvery(wait, azureGroupPollInterval, func() (bool, error) {
		if err := r.checkAzure(wait, id, "added management groups"); err != nil {
			return false, err
		}
		var err error
		if conn, err = getAzureConnection(wait, r.client, id); err != nil {
			return false, fmt.Errorf("reading connection %s: %w", id, err)
		}
		tflog.Debug(ctx, "Waiting for Stream Security to list an added management group", map[string]interface{}{
			"connection_id": id, "added": added,
		})
		return len(intersection(added, conn.Install.ManagementGroups)) > 0, nil
	})
	if errors.Is(err, context.DeadlineExceeded) {
		return conn, groupsNotListedError(added)
	}
	return conn, err
}

func groupsNotListedError(added []string) error {
	return fmt.Errorf("timed out waiting for Stream Security to list the added management groups %s, which comes before removing "+
		"the groups it lists: a connection keeps at least one group. Azure can take some minutes to show Stream Security's app its Reader "+
		"role at a new group, and a sync that finds no subscription in the connection's groups changes nothing, so an added group needs "+
		"a subscription. Apply again once Stream Security lists it", strings.Join(added, ", "))
}

func (data *AzureConnectionAckResourceModel) imported(conn azureConnection) {
	data.Realtime, data.OwnHub, data.Entra = azureLogsModel(conn.Access)
	data.ManagementGroups = stringSetValue(conn.Install.ManagementGroups)
	data.ExcludedSubscriptionIDs = stringSetValue(nil)
	data.AutoOnboard = types.BoolValue(true)
	if conn.Scope != azureScopeSubscriptions {
		data.ExcludedSubscriptionIDs = stringSetValue(conn.UnscannedSubscriptions)
		data.AutoOnboard = types.BoolValue(conn.AutoOnboard == nil || *conn.AutoOnboard)
	}
	if conn.Auth == azureAuthOwnApp {
		data.OwnAppClientID = types.StringValue(conn.ClientID)
	}
}

func (data AzureConnectionAckResourceModel) checkSubscriptionSettings(conn azureConnection) error {
	if conn.Scope == azureScopeSubscriptions && (len(data.ExcludedSubscriptionIDs.Elements()) > 0 || !data.AutoOnboard.ValueBool()) {
		return fmt.Errorf("connection %s covers only the subscriptions it lists: leave out excluded_subscription_ids and auto_onboard",
			data.ConnectionID.ValueString())
	}
	return nil
}

func (data AzureConnectionAckResourceModel) auth() string {
	if data.OwnAppClientID.ValueString() != "" {
		return azureAuthOwnApp
	}
	return azureAuthStreamApp
}

func (data AzureConnectionAckResourceModel) logs() azureLogs {
	return azureLogsOf(data.Realtime, data.OwnHub, data.Entra)
}

func pollAzure(ctx context.Context, check func() (bool, error)) error {
	return pollAzureEvery(ctx, azureConnectionPollInterval, check)
}

func pollAzureEvery(ctx context.Context, interval time.Duration, check func() (bool, error)) error {
	for {
		done, err := check()
		if done || (err != nil && !retriable(ctx, err)) {
			return err
		}
		if err != nil {
			tflog.Warn(ctx, "Retrying a Stream Security call", map[string]interface{}{"error": err.Error()})
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			if err != nil {
				return err
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}

type lastTry struct{ error }

func (e lastTry) Unwrap() error { return e.error }

func retrySecret(ctx context.Context, call func() error) error {
	start := time.Now()
	return retryAzure(ctx, func() error {
		err := call()
		if secretNotKnownYet(err) && time.Since(start) >= azureSecretPropagation {
			return lastTry{err}
		}
		return err
	})
}

func secretNotKnownYet(err error) bool {
	var apiErr *client.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest &&
		(strings.HasPrefix(apiErr.Detail, azureSecretRefusedText) || strings.HasPrefix(apiErr.Detail, azureAppUnknownText))
}

func retryAzure(ctx context.Context, call func() error) error {
	return pollAzure(ctx, func() (bool, error) {
		err := call()
		return err == nil, err
	})
}

func retriable(ctx context.Context, err error) bool {
	var stop lastTry
	if ctx.Err() != nil || errors.As(err, &stop) {
		return false
	}
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return true
		case http.StatusConflict:
			return strings.HasPrefix(apiErr.Detail, azureSyncingText)
		case http.StatusBadRequest:
			return secretNotKnownYet(err) || strings.HasPrefix(apiErr.Detail, azureCouldNotCheckText)
		}
		return false
	}
	var urlErr *url.Error
	return errors.As(err, &urlErr)
}

func timedOut(ctx context.Context, err error) bool {
	return err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded)
}

func consentTimeoutError(last azureConsentAnswer) error {
	if missing := last.Connection.Consent.Missing; len(missing) > 0 {
		return fmt.Errorf("timed out waiting for Stream Security's app to hold all its Microsoft Graph permissions; still missing: %s. "+
			"Grant them to the app in the tenant (Azure can take some minutes to show a new grant), then apply again",
			strings.Join(missing, ", "))
	}
	return errors.New("timed out waiting for Stream Security's app to be approved in the tenant. " +
		"Grant the app its Microsoft Graph permissions in the tenant, then apply again")
}

func installFailedError(answer azureVerifyAnswer) error {
	message := "the install failed in Azure"
	if answer.Error != "" {
		message += ": " + answer.Error
	}
	for _, deployment := range answer.Deployments {
		if deployment.State != "Failed" && deployment.State != "Canceled" {
			continue
		}
		where := "management group " + deployment.Group
		if deployment.Group == "" {
			where = "subscription " + deployment.SubscriptionID
		}
		message += fmt.Sprintf("\n- %s: deployment %s %s, correlation id %s",
			where, deployment.Name, strings.ToLower(deployment.State), deployment.CorrelationID)
	}
	return errors.New(message)
}

func installTimeoutError(last azureVerifyAnswer) error {
	if last.State == "running" {
		return errors.New("timed out waiting for the install in Azure, which is still running. Apply again once it finishes")
	}
	return errors.New("timed out waiting for Stream Security to find the install records in Azure. " +
		"Check that the install finished in the tenant, then apply again")
}

func seenUnticked(conn azureConnection, autoOnboard bool, named []string) []string {
	seen := append([]string{}, conn.UnscannedSubscriptions...)
	if !autoOnboard && conn.AutoOnboard != nil && !*conn.AutoOnboard {
		seen = append([]string{}, intersection(seen, named)...)
	}
	sort.Strings(seen)
	return seen
}

func difference(values, others []string) []string {
	excluded := map[string]bool{}
	for _, other := range others {
		excluded[strings.ToLower(other)] = true
	}
	var kept []string
	for _, value := range values {
		if !excluded[strings.ToLower(value)] {
			kept = append(kept, value)
		}
	}
	return kept
}

func intersection(values, others []string) []string {
	return difference(values, difference(values, others))
}

type redactedError struct {
	err    error
	secret string
}

func redacted(err error, secret string) error {
	if secret == "" {
		return err
	}
	return redactedError{err: err, secret: secret}
}

func (e redactedError) Error() string {
	return client.Redact(e.err.Error(), e.secret)
}

func (e redactedError) Unwrap() error {
	return e.err
}
