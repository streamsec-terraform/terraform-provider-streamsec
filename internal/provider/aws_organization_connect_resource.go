package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"terraform-provider-streamsec/internal/client"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ resource.Resource = &AWSOrganizationConnectResource{}
var _ resource.ResourceWithValidateConfig = &AWSOrganizationConnectResource{}
var _ resource.ResourceWithModifyPlan = &AWSOrganizationConnectResource{}

func NewAWSOrganizationConnectResource() resource.Resource {
	return &AWSOrganizationConnectResource{}
}

type AWSOrganizationConnectResource struct {
	client *client.Client
}

type AWSOrganizationConnectResourceModel struct {
	OrganizationID                 types.String `tfsdk:"organization_id"`
	OrganizationalUnitIDs          types.List   `tfsdk:"organizational_unit_ids"`
	RealtimeRegions                types.List   `tfsdk:"realtime_regions"`
	AutoOnboard                    types.Bool   `tfsdk:"auto_onboard"`
	IncludedAccountIDs             types.List   `tfsdk:"included_account_ids"`
	ExcludedAccountIDs             types.List   `tfsdk:"excluded_account_ids"`
	TimeoutMinutes                 types.Int64  `tfsdk:"timeout_minutes"`
	RootID                         types.String `tfsdk:"root_id"`
	EffectiveOrganizationalUnitIDs types.List   `tfsdk:"effective_organizational_unit_ids"`
	EffectiveRealtimeRegions       types.List   `tfsdk:"effective_realtime_regions"`
	CollectorSkipAccountIDs        types.List   `tfsdk:"collector_skip_account_ids"`
}

const maxSelectionAccounts = 1000
const accountsPageSize = 100

func (r *AWSOrganizationConnectResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aws_organization_connect"
}

func emptyStringList() types.List {
	return types.ListValueMust(types.StringType, []attr.Value{})
}

func (r *AWSOrganizationConnectResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	computedList := func(description string) schema.ListAttribute {
		return schema.ListAttribute{Description: description, Computed: true, ElementType: types.StringType}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Waits until Stream shows the AWS organization as connected, then saves the organizational units, real-time regions and account selection. Give top-level OUs only: Stream drops an OU under another chosen one. Delete does nothing; `streamsec_aws_organization` removes the organization.",
		Attributes: map[string]schema.Attribute{
			"organization_id": schema.StringAttribute{
				Description: "The ID of the `streamsec_aws_organization` resource.",
				Required:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"organizational_unit_ids": schema.ListAttribute{
				Description: "The root ID or the top-level OU IDs to scan. Top-level OUs only.",
				Required:    true,
				ElementType: types.StringType,
			},
			"realtime_regions": schema.ListAttribute{
				Description: "Regions for real-time events. Not set: what Stream found, which can mean off. Empty: off. Set back to null after a value: Stream keeps the last saved regions.",
				Optional:    true,
				ElementType: types.StringType,
			},
			"auto_onboard": schema.BoolAttribute{
				Description: "Onboard new accounts of the organization automatically. Default `true`, or `false` with `included_account_ids`, which is exact (`true` is then an error).",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
			},
			"included_account_ids": schema.ListAttribute{
				Description: "Scan only these accounts; accounts that join later are not scanned (`auto_onboard` does not apply). The lists change scanning only. Not with `excluded_account_ids`. Up to 1000 accounts in the organization.",
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				Default:     listdefault.StaticValue(emptyStringList()),
			},
			"excluded_account_ids": schema.ListAttribute{
				Description: "Scan all accounts except these. Not with `included_account_ids`. Up to 1000 accounts in the organization.",
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				Default:     listdefault.StaticValue(emptyStringList()),
			},
			"timeout_minutes": schema.Int64Attribute{
				Description: "Minutes to wait for the organization to connect.",
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(30),
				Validators:  []validator.Int64{int64validator.AtLeast(1)},
			},
			"root_id": schema.StringAttribute{
				Description:   "The root ID of the AWS organization.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"effective_organizational_unit_ids": computedList("The OU IDs as Stream stores them."),
			"effective_realtime_regions":        computedList("The real-time regions as Stream stores them."),
			"collector_skip_account_ids":        computedList("The accounts the collectors skip. Pass them to the install stack."),
		},
	}
}

func (r *AWSOrganizationConnectResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *AWSOrganizationConnectResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var included, excluded types.List
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("included_account_ids"), &included)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("excluded_account_ids"), &excluded)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if len(included.Elements()) > 0 && len(excluded.Elements()) > 0 {
		resp.Diagnostics.AddAttributeError(path.Root("excluded_account_ids"), "Conflicting account lists",
			"Set either included_account_ids or excluded_account_ids, not both.")
	}
	var autoOnboard types.Bool
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("auto_onboard"), &autoOnboard)...)
	if len(included.Elements()) > 0 && autoOnboard.ValueBool() {
		resp.Diagnostics.AddAttributeError(path.Root("auto_onboard"), "auto_onboard with included_account_ids",
			"included_account_ids is exact: accounts that join later are not scanned. Leave auto_onboard unset or set it to false.")
	}
}

// ModifyPlan plans auto_onboard false with included_account_ids (the list is exact), and keeps the computed
// values from state when folders and regions do not change: account choice, auto_onboard and timeout cannot
// change them.
func (r *AWSOrganizationConnectResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var plan AWSOrganizationConnectResourceModel
	var configAuto types.Bool
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("auto_onboard"), &configAuto)...)
	if resp.Diagnostics.HasError() {
		return
	}
	changed := false
	switch {
	case !configAuto.IsNull():
		// ValidateConfig misses a list known only at plan.
		if configAuto.ValueBool() && !plan.IncludedAccountIDs.IsUnknown() && len(plan.IncludedAccountIDs.Elements()) > 0 {
			resp.Diagnostics.AddAttributeError(path.Root("auto_onboard"), "auto_onboard with included_account_ids",
				"included_account_ids is exact: accounts that join later are not scanned. Leave auto_onboard unset or set it to false.")
			return
		}
	case plan.IncludedAccountIDs.IsUnknown():
		// Known at apply: false with a list, else the default. Unknown until then.
		plan.AutoOnboard = types.BoolUnknown()
		changed = true
	case len(plan.IncludedAccountIDs.Elements()) > 0 && plan.AutoOnboard.ValueBool():
		plan.AutoOnboard = types.BoolValue(false)
		changed = true
	}
	if !req.State.Raw.IsNull() {
		var state AWSOrganizationConnectResourceModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		if resp.Diagnostics.HasError() {
			return
		}
		if plan.OrganizationalUnitIDs.Equal(state.OrganizationalUnitIDs) && plan.RealtimeRegions.Equal(state.RealtimeRegions) {
			plan.EffectiveOrganizationalUnitIDs = state.EffectiveOrganizationalUnitIDs
			plan.EffectiveRealtimeRegions = state.EffectiveRealtimeRegions
			plan.CollectorSkipAccountIDs = state.CollectorSkipAccountIDs
			changed = true
		}
	}
	if changed {
		resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
	}
}

func listToStrings(ctx context.Context, l types.List, diags *diag.Diagnostics) []string {
	var out []string
	if !l.IsNull() && !l.IsUnknown() {
		diags.Append(l.ElementsAs(ctx, &out, false)...)
	}
	return out
}

func stringsToList(ctx context.Context, values []string, diags *diag.Diagnostics) types.List {
	l, d := types.ListValueFrom(ctx, types.StringType, orgList(values))
	diags.Append(d...)
	return l
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	a, b = append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(a)
	sort.Strings(b)
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// effectiveOrg returns the folders, real-time regions and skip list Stream will use: the pending change when it has one.
func effectiveOrg(rec orgRecord) (ouIDs, regions, skip []string) {
	ouIDs, regions, skip = rec.Access.OUIDs, rec.RealtimeRegions, rec.CollectorSkipAccountIDs
	if p := rec.PendingChange; p != nil {
		if p.OUIDs != nil {
			ouIDs = p.OUIDs
		}
		if p.RealtimeRegions != nil {
			regions = p.RealtimeRegions
		}
		if p.CollectorSkipAccountIDs != nil {
			skip = p.CollectorSkipAccountIDs
		}
	}
	return
}

func (r *AWSOrganizationConnectResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AWSOrganizationConnectResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	rootID, err := r.waitConnected(ctx, data.OrganizationID.ValueString(), time.Duration(data.TimeoutMinutes.ValueInt64())*orgTimeoutUnit)
	if err != nil {
		resp.Diagnostics.AddError("The AWS organization is not connected", err.Error())
		return
	}
	data.RootID = types.StringValue(rootID)
	r.save(ctx, &data, saveAll, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// waitConnected polls verify until the organization is CONNECTED and has a root id.
func (r *AWSOrganizationConnectResource) waitConnected(ctx context.Context, id string, timeout time.Duration) (string, error) {
	api := orgAPI{r.client}
	var rootID string
	var last orgRecord
	var roleFailingSince time.Time
	var verifyRetry, getRetry streamRetry
	err := waitFor(ctx, timeout, orgPollInterval, func() (bool, error) {
		rec, err := api.verify(ctx, id)
		if again, err := verifyRetry.check(err); again || err != nil {
			return false, err
		}
		last = rec
		if rec.Status == "CONNECTED" {
			rootID = rec.RootID
			if rootID == "" {
				got, err := api.get(ctx, id)
				if again, err := getRetry.check(err); again || err != nil {
					return false, err
				}
				rootID = got.RootID
			}
			return rootID != "", nil
		}
		settling := false
		for _, check := range rec.AccessChecks {
			if check.State != "failed" {
				continue
			}
			switch check.Code {
			case "STACKSETS":
				return false, fmt.Errorf("check STACKSETS failed: turn on trusted access for CloudFormation StackSets in AWS Organizations")
			case "MANAGEMENT_ACCOUNT":
				return false, fmt.Errorf("check MANAGEMENT_ACCOUNT failed: create the access stack in the management account of the AWS organization")
			case "STACK":
				return false, fmt.Errorf("check STACK failed: the access stack did not complete; read its events in CloudFormation")
			case "ROLE", "READ_ORGANIZATION":
				settling = true
				if roleFailingSince.IsZero() {
					roleFailingSince = time.Now()
				}
				if time.Since(roleFailingSince) >= roleSettling*orgTimeoutUnit {
					return false, fmt.Errorf("check %s still failed %d minutes after the first failure: check the IAM role of the access stack", check.Code, roleSettling)
				}
			}
		}
		if !settling {
			roleFailingSince = time.Time{}
		}
		return false, nil
	})
	if err != nil {
		var checks []string
		for _, c := range last.AccessChecks {
			checks = append(checks, c.Code+"="+c.State)
		}
		return "", fmt.Errorf("organization %s: %s (status %q, checks: %s)", id, err, last.Status, strings.Join(checks, ", "))
	}
	return rootID, nil
}

// save sends folders, real-time regions and selection, then sets the computed values from the last answer.
// saveParts says which settings save sends. An update sends only the changed ones, so an unrelated change
// (for example timeout_minutes) does not send the account choice again.
type saveParts struct{ folders, regions, selection bool }

var saveAll = saveParts{true, true, true}

func (r *AWSOrganizationConnectResource) save(ctx context.Context, data *AWSOrganizationConnectResourceModel, parts saveParts, diags *diag.Diagnostics) {
	api := orgAPI{r.client}
	id := data.OrganizationID.ValueString()
	ouIDs := listToStrings(ctx, data.OrganizationalUnitIDs, diags)
	included := listToStrings(ctx, data.IncludedAccountIDs, diags)
	excluded := listToStrings(ctx, data.ExcludedAccountIDs, diags)
	if diags.HasError() {
		return
	}
	if len(included) > 0 && len(excluded) > 0 {
		// ValidateConfig misses lists known only at apply: checked again before any save.
		diags.AddError("Conflicting account lists", "Set either included_account_ids or excluded_account_ids, not both.")
		return
	}
	var rec orgRecord
	var err error
	saved := false
	if parts.folders {
		if rec, err = api.saveFolders(ctx, id, ouIDs); err != nil {
			diags.AddError("Error saving the organizational units", err.Error())
			return
		}
		saved = true
	}
	if parts.regions && !data.RealtimeRegions.IsNull() {
		regions := listToStrings(ctx, data.RealtimeRegions, diags)
		if diags.HasError() {
			return
		}
		if rec, err = api.saveRealtimeRegions(ctx, id, regions); err != nil {
			diags.AddError("Error saving the real-time regions", err.Error())
			return
		}
		saved = true
	}
	if parts.selection {
		if rec, err = r.saveSelection(ctx, id, included, excluded, data.AutoOnboard.ValueBool(), diags); err != nil {
			return
		}
		saved = true
	}
	if !saved {
		return
	}
	ous, regions, skip := effectiveOrg(rec)
	data.EffectiveOrganizationalUnitIDs = stringsToList(ctx, ous, diags)
	data.EffectiveRealtimeRegions = stringsToList(ctx, regions, diags)
	data.CollectorSkipAccountIDs = stringsToList(ctx, skip, diags)
}

// saveSelection sends the account choice. With included_account_ids the list is exact, so auto_onboard is sent off.
func (r *AWSOrganizationConnectResource) saveSelection(ctx context.Context, id string, included, excluded []string, autoOnboard bool, diags *diag.Diagnostics) (orgRecord, error) {
	ticked, unticked, selectAll, unknown, err := r.selection(ctx, id, included, excluded)
	if err != nil {
		diags.AddError("Error choosing the accounts", err.Error())
		return orgRecord{}, err
	}
	if len(unknown) > 0 {
		diags.AddWarning("Account IDs not in the organization",
			fmt.Sprintf("Organization %s does not list %s. Check the IDs.", id, strings.Join(unknown, ", ")))
	}
	rec, err := orgAPI{r.client}.saveSelection(ctx, id, ticked, unticked, autoOnboard && len(included) == 0, selectAll)
	if err != nil {
		diags.AddError("Error saving the account selection", err.Error())
	}
	return rec, err
}

var errTooManyAccounts = errors.New("too many accounts to list")

// listAccounts reads every member account, with the total Stream gives. It fails on an incomplete list.
func (r *AWSOrganizationConnectResource) listAccounts(ctx context.Context, id string) ([]orgAccount, int, error) {
	api := orgAPI{r.client}
	var all []orgAccount
	total := 0
	for skip := 0; ; skip += accountsPageSize {
		page, err := api.accounts(ctx, id, skip, accountsPageSize)
		if err != nil {
			return nil, 0, err
		}
		total = page.Total
		if page.Current > maxSelectionAccounts {
			return nil, 0, fmt.Errorf("the organization has %d accounts: included_account_ids and excluded_account_ids work up to %d accounts: %w", page.Current, maxSelectionAccounts, errTooManyAccounts)
		}
		all = append(all, page.Results...)
		if len(page.Results) == 0 && skip < page.Total {
			return nil, 0, fmt.Errorf("Stream listed %d of %d accounts of organization %s; try again", skip, page.Total, id)
		}
		if len(page.Results) == 0 || skip+accountsPageSize >= page.Total {
			break
		}
	}
	ids := make([]string, 0, len(all))
	for _, a := range all {
		ids = append(ids, a.AWSAccountID)
	}
	if distinct := len(uniqueStrings(ids)); total > 0 && distinct < total {
		return nil, 0, fmt.Errorf("Stream listed %d of %d accounts of organization %s; try again", distinct, total, id)
	}
	return all, total, nil
}

// refreshSelection shows a choice of accounts changed in Stream as a difference. It compares only the accounts
// the choice covers (in the folders, not connected on their own, still members) and that have a choice: an
// account with none (for example one that joined with auto_onboard off) follows auto_onboard, not the lists.
// On a difference, the list in use (included_account_ids, else excluded_account_ids) gets Stream's choice.
func (r *AWSOrganizationConnectResource) refreshSelection(ctx context.Context, rec orgRecord, data *AWSOrganizationConnectResourceModel, diags *diag.Diagnostics) {
	// With included_account_ids Stream must have auto_onboard off (the list is exact).
	effective := data.AutoOnboard.ValueBool() && len(data.IncludedAccountIDs.Elements()) == 0
	if rec.AutoOnboard != nil && !data.AutoOnboard.IsNull() && *rec.AutoOnboard != effective {
		data.AutoOnboard = types.BoolValue(*rec.AutoOnboard)
	}
	if rec.InstallDoneAt == "" {
		return // before the install, Stream does not know yet which accounts the choice covers
	}
	members, _, err := r.listAccounts(ctx, data.OrganizationID.ValueString())
	if errors.Is(err, errTooManyAccounts) {
		return // chosen by folder: no list to compare
	}
	if err != nil {
		diags.AddWarning("Account choice not read", fmt.Sprintf("A change of the accounts in Stream does not show in this plan: %s", err))
		return
	}
	included := listToStrings(ctx, data.IncludedAccountIDs, diags)
	excluded := listToStrings(ctx, data.ExcludedAccountIDs, diags)
	inIncluded, inExcluded := uniqueStrings(included), uniqueStrings(excluded)
	var selected, unselected []string
	changed := false
	for _, a := range members {
		if !a.InAccess || a.AlreadyConnected || a.LeftAt != "" || a.Selected == nil {
			continue
		}
		want := true
		if len(included) > 0 {
			want = inIncluded[a.AWSAccountID]
		} else if len(excluded) > 0 {
			want = !inExcluded[a.AWSAccountID]
		}
		if *a.Selected != want {
			changed = true
		}
		if *a.Selected {
			selected = append(selected, a.AWSAccountID)
		} else {
			unselected = append(unselected, a.AWSAccountID)
		}
	}
	if !changed {
		return
	}
	sort.Strings(selected)
	sort.Strings(unselected)
	if len(included) > 0 {
		data.IncludedAccountIDs = stringsToList(ctx, selected, diags)
	} else {
		data.ExcludedAccountIDs = stringsToList(ctx, unselected, diags)
	}
}

// selection turns the include or exclude list into ticked and unticked accounts; no list selects all.
// unknown lists the given IDs the organization does not have, only when every account was read.
func (r *AWSOrganizationConnectResource) selection(ctx context.Context, id string, included, excluded []string) (ticked, unticked []string, selectAll bool, unknown []string, err error) {
	if len(included) == 0 && len(excluded) == 0 {
		return nil, nil, true, nil, nil
	}
	members, total, err := r.listAccounts(ctx, id)
	if err != nil {
		return nil, nil, false, nil, err
	}
	var all []string
	for _, a := range members {
		all = append(all, a.AWSAccountID)
	}
	listed := map[string]bool{}
	for _, a := range included {
		listed[a] = true
	}
	for _, a := range excluded {
		listed[a] = true
	}
	known := map[string]bool{}
	for _, a := range all {
		known[a] = true
	}
	if total > 0 && len(known) >= total {
		named := map[string]bool{}
		for _, a := range append(append([]string{}, included...), excluded...) {
			if !known[a] && !named[a] {
				named[a] = true
				unknown = append(unknown, a)
			}
		}
	}
	if len(included) > 0 {
		ticked = included
	}
	for _, a := range all {
		if len(included) > 0 && !listed[a] {
			unticked = append(unticked, a)
		}
		if len(excluded) > 0 {
			if listed[a] {
				unticked = append(unticked, a)
			} else {
				ticked = append(ticked, a)
			}
		}
	}
	return ticked, unticked, false, unknown, nil
}

func (r *AWSOrganizationConnectResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data AWSOrganizationConnectResourceModel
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
	ous, regions, skip := effectiveOrg(rec)
	if !sameStrings(ous, listToStrings(ctx, data.EffectiveOrganizationalUnitIDs, &resp.Diagnostics)) {
		data.OrganizationalUnitIDs = stringsToList(ctx, ous, &resp.Diagnostics)
	}
	// Null realtime_regions means Stream default: no value to bring back.
	if !data.RealtimeRegions.IsNull() && !sameStrings(regions, listToStrings(ctx, data.EffectiveRealtimeRegions, &resp.Diagnostics)) {
		data.RealtimeRegions = stringsToList(ctx, regions, &resp.Diagnostics)
	}
	data.EffectiveOrganizationalUnitIDs = stringsToList(ctx, ous, &resp.Diagnostics)
	data.EffectiveRealtimeRegions = stringsToList(ctx, regions, &resp.Diagnostics)
	data.CollectorSkipAccountIDs = stringsToList(ctx, skip, &resp.Diagnostics)
	if rec.RootID != "" {
		data.RootID = types.StringValue(rec.RootID)
	}
	r.refreshSelection(ctx, rec, &data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AWSOrganizationConnectResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state AWSOrganizationConnectResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.RootID = state.RootID
	planned := plan
	r.save(ctx, &plan, saveParts{
		folders:   !plan.OrganizationalUnitIDs.Equal(state.OrganizationalUnitIDs),
		regions:   !plan.RealtimeRegions.Equal(state.RealtimeRegions),
		selection: !plan.IncludedAccountIDs.Equal(state.IncludedAccountIDs) || !plan.ExcludedAccountIDs.Equal(state.ExcludedAccountIDs) || !plan.AutoOnboard.Equal(state.AutoOnboard),
	}, &resp.Diagnostics)
	// A planned (known) value must not change in apply.
	if !planned.EffectiveOrganizationalUnitIDs.IsUnknown() {
		plan.EffectiveOrganizationalUnitIDs = planned.EffectiveOrganizationalUnitIDs
		plan.EffectiveRealtimeRegions = planned.EffectiveRealtimeRegions
		plan.CollectorSkipAccountIDs = planned.CollectorSkipAccountIDs
	}
	// Nothing saved (for example realtime_regions removed, which keeps the last saved regions): the last values.
	if plan.EffectiveOrganizationalUnitIDs.IsUnknown() {
		plan.EffectiveOrganizationalUnitIDs = state.EffectiveOrganizationalUnitIDs
		plan.EffectiveRealtimeRegions = state.EffectiveRealtimeRegions
		plan.CollectorSkipAccountIDs = state.CollectorSkipAccountIDs
	}
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *AWSOrganizationConnectResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
}

func uniqueStrings(in []string) map[string]bool {
	out := make(map[string]bool, len(in))
	for _, v := range in {
		out[v] = true
	}
	return out
}
