package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"terraform-provider-streamsec/internal/client"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ resource.Resource = &AWSLogSourceResource{}
var _ resource.ResourceWithValidateConfig = &AWSLogSourceResource{}
var _ resource.ResourceWithModifyPlan = &AWSLogSourceResource{}

// The backend's rules (packages/schema/src/integrations.ts).
var (
	logSourceStreamIDPattern = regexp.MustCompile(`^[0-9a-f]{24}$`)
	logSourceRegionPattern   = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d{1,2}$`)
	logSourceOUIDPattern     = regexp.MustCompile(`^(r-[0-9a-z]{4,32}|ou-[0-9a-z]{4,32}-[0-9a-z]{8,32})$`)
	logSourceBucketPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	logSourceKMSKeyPattern   = regexp.MustCompile(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/(mrk-[0-9a-f]{32}|[0-9a-f-]{36})$`)
	logSourceTopicPattern    = regexp.MustCompile(`^arn:aws[a-z-]*:sns:[a-z0-9-]+:\d{12}:[A-Za-z0-9_-]{1,256}$`)
)

const (
	logSourceOnlyFoldersLimit = 10
	logSourceSkipFoldersLimit = 100
)

func NewAWSLogSourceResource() resource.Resource {
	return &AWSLogSourceResource{}
}

type AWSLogSourceResource struct {
	client *client.Client
}

type AWSLogSourceResourceModel struct {
	ID             types.String `tfsdk:"id"`
	Kind           types.String `tfsdk:"kind"`
	AccountID      types.String `tfsdk:"account_id"`
	OrganizationID types.String `tfsdk:"organization_id"`
	OUIDs          types.List   `tfsdk:"ou_ids"`
	Regions        types.List   `tfsdk:"regions"`
	Bucket         types.String `tfsdk:"bucket"`
	Region         types.String `tfsdk:"region"`
	Read           types.String `tfsdk:"read"`
	Folders        types.List   `tfsdk:"folders"`
	KmsKeyArn      types.String `tfsdk:"kms_key_arn"`
	DeliveryMode   types.String `tfsdk:"delivery_mode"`
	TopicArn       types.String `tfsdk:"topic_arn"`
	EksAuditFiles  types.Bool   `tfsdk:"eks_audit_files"`
	FindKmsKey     types.Bool   `tfsdk:"find_kms_key"`
	RetryToken     types.String `tfsdk:"retry_token"`
	StackName      types.String `tfsdk:"stack_name"`
	StackRegion    types.String `tfsdk:"stack_region"`
	StackAccountID types.String `tfsdk:"stack_account_id"`
	TemplateURL    types.String `tfsdk:"template_url"`
	Parameters     types.Map    `tfsdk:"parameters"`
}

func (r *AWSLogSourceResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aws_log_source"
}

func (r *AWSLogSourceResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	matches := func(re *regexp.Regexp, what string) []validator.String {
		return []validator.String{stringvalidator.RegexMatches(re, "must be "+what)}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "An AWS log source in Stream Security: an S3 bucket of logs, or EKS audit logs of one account or of OUs. Deploy the stack from `stack_name`, `stack_region`, `template_url` and `parameters`. Do not use `create_before_destroy`.\n\nThe collection token is in `parameters` (sensitive). Import is not supported.",
		Attributes: map[string]schema.Attribute{
			"id": computedOnce("The ID of the log source."),
			"kind": schema.StringAttribute{
				Description:   "`bucket`, `eks_account` or `eks_org`. Changing it replaces the resource.",
				Required:      true,
				Validators:    []validator.String{stringvalidator.OneOf("bucket", "eks_account", "eks_org")},
				PlanModifiers: replace,
			},
			"account_id": schema.StringAttribute{
				Description:   "The Stream ID of the AWS account. For `bucket` and `eks_account`. Changing it replaces the resource.",
				Optional:      true,
				Validators:    matches(logSourceStreamIDPattern, "a Stream account ID (24 hex characters)"),
				PlanModifiers: replace,
			},
			"organization_id": schema.StringAttribute{
				Description:   "The Stream ID of a connected AWS organization. Optional, for `eks_org`. Changing it replaces the resource.",
				Optional:      true,
				Validators:    matches(logSourceStreamIDPattern, "a Stream organization ID (24 hex characters)"),
				PlanModifiers: replace,
			},
			"ou_ids": schema.ListAttribute{
				Description: "The root ID or OU IDs. For `eks_org`. Changing it replaces the resource.",
				Optional:    true,
				ElementType: types.StringType,
				Validators: []validator.List{
					listvalidator.SizeAtLeast(1),
					listvalidator.ValueStringsAre(stringvalidator.RegexMatches(logSourceOUIDPattern, "must be a root ID (r-...) or an OU ID (ou-...)")),
				},
				PlanModifiers: []planmodifier.List{listplanmodifier.RequiresReplace()},
			},
			"regions": schema.ListAttribute{
				Description: "The regions of the EKS clusters. For `eks_account` (changes in place) and `eks_org` (replaces).",
				Optional:    true,
				ElementType: types.StringType,
				Validators: []validator.List{
					listvalidator.SizeAtLeast(1),
					listvalidator.ValueStringsAre(stringvalidator.RegexMatches(logSourceRegionPattern, "must be an AWS region")),
				},
				PlanModifiers: []planmodifier.List{listplanmodifier.RequiresReplaceIf(logSourceRegionsReplaceIf,
					"Replaces the resource for kind eks_org.", "Replaces the resource for kind `eks_org`.")},
			},
			"bucket": schema.StringAttribute{
				Description:   "The bucket name. For `bucket`. Changing it replaces the resource.",
				Optional:      true,
				Validators:    matches(logSourceBucketPattern, "an S3 bucket name"),
				PlanModifiers: replace,
			},
			"region": schema.StringAttribute{
				Description:   "The bucket region. For `bucket`. Changing it replaces the resource.",
				Optional:      true,
				Validators:    matches(logSourceRegionPattern, "an AWS region"),
				PlanModifiers: replace,
			},
			"read": schema.StringAttribute{
				Description: "`all`, `only` or `skip` the folders. For `bucket`. Default `all`. Changes in place.",
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("all"),
				Validators:  []validator.String{stringvalidator.OneOf("all", "only", "skip")},
			},
			"folders": schema.ListAttribute{
				Description: "Folders for `read`: up to 10 for `only`, 100 for `skip`. No commas: the stack takes them joined by commas. For `bucket`. Changes in place.",
				Optional:    true,
				ElementType: types.StringType,
				Validators: []validator.List{listvalidator.ValueStringsAre(
					stringvalidator.RegexMatches(regexp.MustCompile(`^[^,]*$`), "must not contain a comma (the stack takes the folders joined by commas)"))},
			},
			"kms_key_arn": schema.StringAttribute{
				Description: "KMS key ARN of the bucket files. For `bucket`. Not set: Stream finds it at plan, if the bucket and account are known then. Changing it replaces the resource.",
				Optional:    true,
				Computed:    true,
				Validators:  matches(logSourceKMSKeyPattern, "a KMS key ARN, not an alias"),
				PlanModifiers: []planmodifier.String{
					logSourceKeepPriorValue{},
					stringplanmodifier.RequiresReplace(),
				},
			},
			"delivery_mode": schema.StringAttribute{
				Description:   "How new files reach the collector: `eventbridge`, `sqs`, `sns` or `controltower` (the last two need `topic_arn`). For `bucket`. Default `eventbridge`. Changing it replaces the resource.",
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString("eventbridge"),
				Validators:    []validator.String{stringvalidator.OneOf("eventbridge", "sns", "sqs", "controltower")},
				PlanModifiers: replace,
			},
			"topic_arn": schema.StringAttribute{
				Description:   "The SNS topic for `sns` and `controltower`. For `bucket`. Changing it replaces the resource.",
				Optional:      true,
				Validators:    matches(logSourceTopicPattern, "an SNS topic ARN"),
				PlanModifiers: replace,
			},
			"find_kms_key": schema.BoolAttribute{
				Description: "Fill `kms_key_arn` from Stream's bucket check, only when the source is created: turning it on later finds no key for the source, so set `kms_key_arn` for it. When the bucket or account is known only at apply, the key is then unknown until apply. Set `false` to keep it null at plan (for example to decide a KMS grant at plan); the key then comes only from `kms_key_arn`. Known only at apply: the key is unknown at plan; if the bucket or account is also known only at apply, it is null, so the value must then turn out `false`. For `bucket`. Default `true`.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
			},
			"eks_audit_files": schema.BoolAttribute{
				Description:   "The bucket holds EKS audit logs from Firehose. For `bucket`. Default `false`. Changing it replaces the resource.",
				Optional:      true,
				Computed:      true,
				Default:       booldefault.StaticBool(false),
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.RequiresReplace()},
			},
			"retry_token": schema.StringAttribute{
				Description: "Change it to load the newest template into `template_url`. For EKS kinds, also set the stack parameter `RetryToken` to it.",
				Optional:    true,
			},
			"stack_name":       computedOnce("The name the stack must have."),
			"stack_region":     computedOnce("The region of the stack."),
			"stack_account_id": computedOnce("The AWS account of the stack."),
			"template_url": schema.StringAttribute{
				Description:   "The template of the stack.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"parameters": schema.MapAttribute{
				Description:   "The stack parameters, with the collection token.",
				Computed:      true,
				Sensitive:     true,
				ElementType:   types.StringType,
				PlanModifiers: []planmodifier.Map{mapplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func logSourceRegionsReplaceIf(ctx context.Context, req planmodifier.ListRequest, resp *listplanmodifier.RequiresReplaceIfFuncResponse) {
	var kind types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("kind"), &kind)...)
	resp.RequiresReplace = kind.ValueString() == "eks_org"
}

func (r *AWSLogSourceResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

// logSourceKeepPriorValue plans the prior value, null included, while the config has none.
// UseStateForUnknown skips a null prior value, and RequiresReplace would then replace.
type logSourceKeepPriorValue struct{}

func (logSourceKeepPriorValue) Description(context.Context) string {
	return "Keeps the prior value when the config has none."
}

func (m logSourceKeepPriorValue) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (logSourceKeepPriorValue) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.State.Raw.IsNull() || !req.PlanValue.IsUnknown() || req.ConfigValue.IsUnknown() {
		return
	}
	resp.PlanValue = req.StateValue
}

func (r *AWSLogSourceResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var c AWSLogSourceResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &c)...)
	if resp.Diagnostics.HasError() || c.Kind.IsUnknown() {
		return
	}
	kind := c.Kind.ValueString()
	required := map[string][]string{
		"bucket":      {"account_id", "bucket", "region"},
		"eks_account": {"account_id", "regions"},
		"eks_org":     {"ou_ids", "regions"},
	}[kind]
	allowed := map[string][]string{
		"bucket":      {"account_id", "bucket", "region", "read", "folders", "kms_key_arn", "delivery_mode", "topic_arn", "eks_audit_files"},
		"eks_account": {"account_id", "regions"},
		"eks_org":     {"organization_id", "ou_ids", "regions"},
	}[kind]
	if allowed == nil {
		return
	}
	fields := []struct {
		name  string
		value attr.Value
	}{
		{"account_id", c.AccountID}, {"organization_id", c.OrganizationID}, {"ou_ids", c.OUIDs}, {"regions", c.Regions},
		{"bucket", c.Bucket}, {"region", c.Region}, {"read", c.Read}, {"folders", c.Folders}, {"kms_key_arn", c.KmsKeyArn},
		{"delivery_mode", c.DeliveryMode}, {"topic_arn", c.TopicArn}, {"eks_audit_files", c.EksAuditFiles},
	}
	for _, f := range fields {
		switch {
		case f.value.IsNull() && slices.Contains(required, f.name):
			resp.Diagnostics.AddAttributeError(path.Root(f.name), "Missing attribute", fmt.Sprintf("Kind %s needs %s.", kind, f.name))
		case !f.value.IsNull() && !slices.Contains(allowed, f.name):
			resp.Diagnostics.AddAttributeError(path.Root(f.name), "Attribute not used for this kind", fmt.Sprintf("Remove %s: kind %s does not use it.", f.name, kind))
		}
	}
	if kind != "bucket" {
		return
	}

	read := logSourceValueOr(c.Read, "all")
	if !c.Read.IsUnknown() && !c.Folders.IsUnknown() {
		n := len(c.Folders.Elements())
		switch {
		case read == "all" && n > 0:
			resp.Diagnostics.AddAttributeError(path.Root("folders"), "Folders need read", `read = "all" takes no folders. Set read to "only" or "skip", or remove folders.`)
		case read != "all" && n == 0:
			resp.Diagnostics.AddAttributeError(path.Root("folders"), "Missing folders", fmt.Sprintf("read = %q needs one or more folders.", read))
		case read == "only" && n > logSourceOnlyFoldersLimit:
			resp.Diagnostics.AddAttributeError(path.Root("folders"), "Too many folders", fmt.Sprintf(`read = "only" takes at most %d folders.`, logSourceOnlyFoldersLimit))
		case read == "skip" && n > logSourceSkipFoldersLimit:
			resp.Diagnostics.AddAttributeError(path.Root("folders"), "Too many folders", fmt.Sprintf(`read = "skip" takes at most %d folders.`, logSourceSkipFoldersLimit))
		}
	}
	if c.DeliveryMode.IsUnknown() {
		return
	}
	switch mode := logSourceValueOr(c.DeliveryMode, "eventbridge"); mode {
	case "sns", "controltower":
		if c.TopicArn.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("topic_arn"), "Missing topic_arn", fmt.Sprintf("delivery_mode = %q needs topic_arn.", mode))
		}
		if !c.Read.IsUnknown() && read != "all" {
			resp.Diagnostics.AddAttributeError(path.Root("read"), "A topic reads every file", fmt.Sprintf(`delivery_mode = %q reads every file: set read to "all".`, mode))
		}
	default:
		if !c.TopicArn.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("topic_arn"), "topic_arn not used", fmt.Sprintf(`Remove topic_arn: it is for delivery_mode "sns" or "controltower", not %q.`, mode))
		}
	}
}

func logSourceValueOr(v types.String, fallback string) string {
	if v.IsNull() {
		return fallback
	}
	return v.ValueString()
}

// logSourceReplacedKMSKey holds the prior kms_key_arn, bucket and account_id for the new object of a
// replace, which Terraform plans with a null prior state and the first plan's private data.
const logSourceReplacedKMSKey = "replaced_kms_key_arn"

type logSourceReplaced struct {
	KmsKeyArn *string `json:"kms_key_arn"`
	Bucket    *string `json:"bucket"`
	AccountID *string `json:"account_id"`
	ID        *string `json:"id"`
}

func (r *AWSLogSourceResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var plan AWSLogSourceResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !req.State.Raw.IsNull() {
		var state AWSLogSourceResourceModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		if resp.Diagnostics.HasError() {
			return
		}
		if resp.Private != nil {
			prior, _ := json.Marshal(logSourceReplaced{state.KmsKeyArn.ValueStringPointer(), state.Bucket.ValueStringPointer(), state.AccountID.ValueStringPointer(), state.ID.ValueStringPointer()})
			resp.Diagnostics.Append(resp.Private.SetKey(ctx, logSourceReplacedKMSKey, prior)...)
		}
		changed := logSourceStackInputs(ctx, &plan, &resp.Diagnostics)
		if !plan.RetryToken.Equal(state.RetryToken) {
			// Unknown: the template may change, and the check below runs when the token is known (at apply).
			if !plan.RetryToken.IsUnknown() && plan.Kind.ValueString() == "eks_org" && plan.OrganizationID.IsNull() {
				resp.Diagnostics.AddAttributeError(path.Root("retry_token"), "No template updates without organization_id",
					"Stream cannot read this StackSet, so it cannot give a newer template. Set organization_id (the connected organization) to get template updates.")
				return
			}
			plan.TemplateURL = types.StringUnknown()
			changed = true
		}
		if changed && !resp.Diagnostics.HasError() {
			resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
		}
		return
	}

	var configKey types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("kms_key_arn"), &configKey)...)
	raw, diags := req.Private.GetKey(ctx, logSourceReplacedKMSKey)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() || plan.Kind.IsUnknown() {
		return
	}
	var prior *logSourceReplaced
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &prior); err != nil {
			resp.Diagnostics.AddError("Error reading the prior kms_key_arn", err.Error())
			return
		}
	}
	switch {
	case plan.Kind.ValueString() != "bucket":
		plan.KmsKeyArn = types.StringNull()
	case prior != nil && plan.Bucket.Equal(types.StringPointerValue(prior.Bucket)) && plan.AccountID.Equal(types.StringPointerValue(prior.AccountID)):
		// The new object of a replace of the same bucket: no check, as the old source still holds it.
		if configKey.IsNull() {
			plan.KmsKeyArn = types.StringPointerValue(prior.KmsKeyArn)
		}
	case plan.Bucket.IsUnknown() || plan.AccountID.IsUnknown():
		// Known only at apply (for example depends_on on the module): no check, and a known key
		// so that the module's KMS grant count is known at plan.
		sameBucket := prior != nil && plan.Bucket.Equal(types.StringPointerValue(prior.Bucket))
		if configKey.IsNull() && sameBucket {
			plan.KmsKeyArn = types.StringPointerValue(prior.KmsKeyArn)
		} else if configKey.IsNull() {
			// find_kms_key on: unknown, so the plan made again at apply may fill it. Off or unknown: null, known
			// at plan (the log-source module's KMS grant for_each needs it known on Terraform before 1.6).
			plan.KmsKeyArn = types.StringNull()
			if plan.FindKmsKey.ValueBool() {
				plan.KmsKeyArn = types.StringUnknown()
			}
			resp.Diagnostics.AddWarning("Bucket not checked",
				"The bucket or the Stream account is known only at apply, so Stream cannot check the bucket or find its KMS key. For a customer managed key, set kms_key_arn.")
		}
	default:
		// The new object of a replace of the same bucket (for example a new Stream account id): the old
		// source still lists the bucket until it is destroyed, so that is not an error.
		replacing := ""
		if prior != nil && prior.ID != nil && plan.Bucket.Equal(types.StringPointerValue(prior.Bucket)) {
			replacing = *prior.ID
		}
		facts, ok := r.checkBucket(ctx, plan, replacing, &resp.Diagnostics)
		if !ok {
			return
		}
		if facts != nil && facts.Listed {
			if configKey.IsNull() {
				plan.KmsKeyArn = types.StringPointerValue(prior.KmsKeyArn)
			}
		} else if configKey.IsNull() {
			plan.KmsKeyArn = types.StringNull()
			switch {
			case plan.FindKmsKey.IsUnknown():
				// Known only at apply: when on, the plan made again at apply fills the key.
				plan.KmsKeyArn = types.StringUnknown()
			case !plan.FindKmsKey.ValueBool():
				if facts != nil && facts.KmsKeyArn != nil {
					// Off (for example the log-source module with wait_for): not silent, as the collector cannot
					// read the files without the key.
					resp.Diagnostics.AddWarning("KMS key not used",
						fmt.Sprintf("Bucket %s uses KMS key %s, but find_kms_key is off, so the source gets no key. Set kms_key_arn (or let Stream find the key) so that the collector can read the files.", plan.Bucket.ValueString(), *facts.KmsKeyArn))
				}
			case facts == nil || facts.Region == nil:
				// The check failed or could not read the bucket: a check made again at apply may find a key.
				plan.KmsKeyArn = types.StringUnknown()
			default:
				plan.KmsKeyArn = types.StringPointerValue(facts.KmsKeyArn)
			}
			if facts != nil && facts.Region == nil {
				resp.Diagnostics.AddWarning("Bucket not read",
					fmt.Sprintf("Stream could not read bucket %s, so it could not find a KMS key. If the bucket uses a customer managed KMS key, set kms_key_arn.", plan.Bucket.ValueString()))
			}
		}
		if facts != nil {
			logSourceWarnForeignKey(plan.KmsKeyArn, facts.AwsAccountID, &resp.Diagnostics)
		}
	}
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

// bucketCheckRetryDelay is the wait between two bucket checks (a var for tests).
var bucketCheckRetryDelay = 2 * time.Second

// checkBucket reports the bucket facts. A failed call is a warning and returns nil facts.
// replacing is the ID of the source a replace destroys first; the bucket listed by it is not an error.
func (r *AWSLogSourceResource) checkBucket(ctx context.Context, plan AWSLogSourceResourceModel, replacing string, diags *diag.Diagnostics) (*logSourceBucketFacts, bool) {
	bucket := plan.Bucket.ValueString()
	// Terraform plans a create again at apply, and the key found then must be the one found at plan: a short
	// failure (a Stream error, or a bucket read that did not finish) is tried again, up to streamRetryLimit times.
	var facts logSourceBucketFacts
	var err error
	var retry streamRetry
	for attempt := 1; ; attempt++ {
		facts, err = logSourceAPI{r.client}.checkBucket(ctx, plan.AccountID.ValueString(), bucket, false)
		again, _ := retry.check(err)
		if err == nil {
			again = facts.Region == nil && !facts.RoleFailed && attempt < streamRetryLimit
		}
		if !again {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(bucketCheckRetryDelay):
		}
		if ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		diags.AddWarning("Bucket check failed",
			fmt.Sprintf("Stream could not check bucket %s: %s. If the bucket uses a customer managed KMS key, set kms_key_arn.", bucket, err))
		return nil, true
	}
	switch {
	case facts.Listed && replacing != "" && facts.ListedSourceID == replacing:
		return &facts, true
	case facts.Listed && facts.ListedSourceID != "":
		diags.AddError("Bucket is already a log source",
			fmt.Sprintf("Bucket %s is already Stream log source %s. Remove that source or use another bucket.", bucket, facts.ListedSourceID))
	case facts.Listed:
		diags.AddError("Bucket is already a log source",
			fmt.Sprintf("Bucket %s is already a Stream log source of an account this API token cannot see. Remove that source or use another bucket.", bucket))
	case facts.Elsewhere != nil:
		diags.AddError("Bucket in another Stream account",
			fmt.Sprintf("Bucket %s belongs to Stream account %q (AWS %s). Set account_id to that account.", bucket, facts.Elsewhere.Name, facts.Elsewhere.AwsAccountID))
	case facts.RoleFailed:
		diags.AddError("Stream cannot assume its role",
			fmt.Sprintf("Stream cannot assume its role in account %s to read bucket %s. Fix the account's access in Stream, then plan again.", plan.AccountID.ValueString(), bucket))
	case facts.UnsupportedRegion:
		region := "its region"
		if facts.Region != nil {
			region = *facts.Region
		}
		diags.AddError("Bucket region not supported",
			fmt.Sprintf("Bucket %s is in %s, where Stream has no log source stack. Use a bucket in a supported region.", bucket, region))
	}
	if diags.HasError() {
		return nil, false
	}
	if e := facts.EarlierReader; e != nil {
		diags.AddWarning("Bucket read by an earlier collector",
			fmt.Sprintf("An earlier Stream collector (%s %s) reads bucket %s, so files arrive twice. Remove it when this source works.", e.Kind, e.Name, bucket))
	}
	if ct := facts.ControlTower; ct != nil && plan.DeliveryMode.ValueString() != "controltower" {
		diags.AddWarning("Control Tower trail found",
			fmt.Sprintf(`A Control Tower trail writes to bucket %s with topic %s. Set delivery_mode = "controltower" and topic_arn to that topic.`, bucket, ct.TopicArn))
	}
	return &facts, true
}

// logSourceWarnForeignKey warns when the key is in another account than the bucket: Terraform cannot grant it.
func logSourceWarnForeignKey(key types.String, bucketAccount string, diags *diag.Diagnostics) {
	if key.IsNull() || key.IsUnknown() || bucketAccount == "" {
		return
	}
	parts := strings.Split(key.ValueString(), ":")
	if len(parts) < 5 || parts[4] == bucketAccount {
		return
	}
	diags.AddWarning("KMS key in another account",
		fmt.Sprintf("Key %s is in AWS account %s, not in the bucket's account %s. Terraform cannot grant access to it: give the module output kms_key_policy_statement to the key owner.",
			key.ValueString(), parts[4], bucketAccount))
}

func (r *AWSLogSourceResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AWSLogSourceResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body := logSourceBody(ctx, data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	api := logSourceAPI{r.client}
	answer, err := api.create(ctx, body)
	if err != nil {
		resp.Diagnostics.AddError("Error creating the log source", err.Error())
		return
	}
	id := answer.Source.ID
	var link logSourceLink
	var values logSourceStackValues
	if len(answer.Links) == 0 {
		err = errors.New("Stream returned no stack link: check that the account or organization is connected in Stream")
	} else {
		link = answer.Links[0]
		values, err = parseLogSourceLink(link.URL)
	}
	if err != nil {
		detail := fmt.Sprintf("%s. The new log source %s was removed.", err, id)
		if rmErr := api.remove(ctx, id); rmErr != nil {
			detail = fmt.Sprintf("%s. Removing the new log source %s also failed: %s. Terraform keeps its ID and removes it at the next apply.", err, id, rmErr)
			// Keep the ID in state (tainted), so the next apply removes the source instead of leaving it unmanaged.
			data.ID = types.StringValue(id)
			for _, v := range []*types.String{&data.StackName, &data.StackRegion, &data.StackAccountID, &data.TemplateURL, &data.KmsKeyArn} {
				if v.IsUnknown() {
					*v = types.StringNull()
				}
			}
			data.Parameters = types.MapNull(types.StringType)
			resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
		}
		resp.Diagnostics.AddError("Error reading the log source stack values", detail)
		return
	}

	data.ID = types.StringValue(id)
	data.StackName = types.StringValue(values.StackName)
	data.StackRegion = types.StringValue(values.Region)
	data.StackAccountID = types.StringValue(link.AwsAccountID)
	data.TemplateURL = types.StringValue(values.TemplateURL)
	params, diags := types.MapValueFrom(ctx, types.StringType, values.Parameters)
	resp.Diagnostics.Append(diags...)
	data.Parameters = params
	if data.KmsKeyArn.IsUnknown() {
		data.KmsKeyArn = types.StringPointerValue(answer.Source.KmsKeyArn)
	} else if data.KmsKeyArn.IsNull() && answer.Source.KmsKeyArn != nil && data.Kind.ValueString() == "bucket" {
		resp.Diagnostics.AddWarning("KMS key not given",
			fmt.Sprintf("Stream found KMS key %s for bucket %s. Set kms_key_arn to it (this replaces the log source) so the collector can decrypt the files.", *answer.Source.KmsKeyArn, data.Bucket.ValueString()))
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func logSourceBody(ctx context.Context, data AWSLogSourceResourceModel, diags *diag.Diagnostics) map[string]interface{} {
	kind := data.Kind.ValueString()
	body := map[string]interface{}{"kind": kind}
	switch kind {
	case "bucket":
		folders := listToStrings(ctx, data.Folders, diags)
		if folders == nil {
			folders = []string{}
		}
		body["account_id"] = data.AccountID.ValueString()
		body["bucket"] = data.Bucket.ValueString()
		body["region"] = data.Region.ValueString()
		body["read"] = map[string]interface{}{"mode": data.Read.ValueString(), "folders": folders}
		body["eks_audit_files"] = data.EksAuditFiles.ValueBool()
		if !data.KmsKeyArn.IsNull() && !data.KmsKeyArn.IsUnknown() {
			body["kms_key_arn"] = data.KmsKeyArn.ValueString()
		}
		switch mode := data.DeliveryMode.ValueString(); mode {
		case "controltower":
			body["control_tower_topic_arn"] = data.TopicArn.ValueString()
		case "sns":
			body["delivery_mode"] = mode
			body["sns_topic_arn"] = data.TopicArn.ValueString()
		default:
			body["delivery_mode"] = mode
		}
	case "eks_account":
		body["account_id"] = data.AccountID.ValueString()
		body["regions"] = listToStrings(ctx, data.Regions, diags)
	case "eks_org":
		if !data.OrganizationID.IsNull() {
			body["organization_id"] = data.OrganizationID.ValueString()
		}
		body["ou_ids"] = listToStrings(ctx, data.OUIDs, diags)
		body["regions"] = listToStrings(ctx, data.Regions, diags)
	}
	return body
}

// Read keeps read, folders and regions from state: Stream shows them only after a stack read.
func (r *AWSLogSourceResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data AWSLogSourceResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	records, err := logSourceAPI{r.client}.list(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Error reading the log source", err.Error())
		return
	}
	for _, rec := range records {
		if rec.ID == data.ID.ValueString() {
			return
		}
	}
	resp.State.RemoveResource(ctx)
}

// Update changes nothing in Stream: the module sets read, folders and regions on the stack.
// A new retry_token loads the newest template.
func (r *AWSLogSourceResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state AWSLogSourceResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.TemplateURL.IsUnknown() {
		answer, err := logSourceAPI{r.client}.readStack(ctx, state.ID.ValueString())
		switch {
		case err != nil:
			resp.Diagnostics.AddError("Error reading the log source stack", err.Error())
		case answer.State != "found" || answer.Stack == nil:
			resp.Diagnostics.AddError("Log source stack not found",
				fmt.Sprintf("Stream does not find stack %s (state %q). Deploy the stack, then change retry_token again.", state.StackName.ValueString(), answer.State))
		case answer.Stack.Latest == nil || answer.Stack.Latest.TemplateURL == "":
			resp.Diagnostics.AddError("No published template",
				"Stream has no published template for this kind of log source. Try again later, or set retry_token back to its prior value.")
		default:
			plan.TemplateURL = types.StringValue(answer.Stack.Latest.TemplateURL)
		}
		if resp.Diagnostics.HasError() {
			return
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *AWSLogSourceResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data AWSLogSourceResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := (logSourceAPI{r.client}).remove(ctx, data.ID.ValueString()); err != nil && !isStatus(err, http.StatusNotFound) {
		resp.Diagnostics.AddError("Error removing the log source", err.Error())
	}
}

// logSourceStackInputs writes read, folders and (eks_account) regions into the stack parameters that carry them,
// so a stack fed from `parameters` gets the change. It reports whether a parameter changed.
func logSourceStackInputs(ctx context.Context, plan *AWSLogSourceResourceModel, diags *diag.Diagnostics) bool {
	if plan.Parameters.IsNull() || plan.Parameters.IsUnknown() {
		return false
	}
	// An input known only at apply: the parameters are known only then too.
	unknownList := func(l types.List) bool {
		if l.IsUnknown() {
			return true
		}
		for _, e := range l.Elements() {
			if e.IsUnknown() {
				return true
			}
		}
		return false
	}
	kind := plan.Kind.ValueString()
	if (kind == "bucket" && (plan.Read.IsUnknown() || unknownList(plan.Folders))) || (kind == "eks_account" && unknownList(plan.Regions)) {
		plan.Parameters = types.MapUnknown(types.StringType)
		return true
	}
	params := map[string]string{}
	diags.Append(plan.Parameters.ElementsAs(ctx, &params, false)...)
	if diags.HasError() {
		return false
	}
	changed := false
	set := func(key, value string) {
		if old, ok := params[key]; ok && old != value {
			params[key] = value
			changed = true
		}
	}
	switch plan.Kind.ValueString() {
	case "bucket":
		if !plan.Read.IsUnknown() && !plan.Read.IsNull() {
			set("Read", plan.Read.ValueString())
		}
		if !plan.Folders.IsUnknown() {
			set("Folders", strings.Join(listToStrings(ctx, plan.Folders, diags), ","))
		}
	case "eks_account":
		if !plan.Regions.IsUnknown() && !plan.Regions.IsNull() {
			set("Regions", strings.Join(listToStrings(ctx, plan.Regions, diags), ","))
		}
	}
	if !changed {
		return false
	}
	m, d := types.MapValueFrom(ctx, types.StringType, params)
	diags.Append(d...)
	plan.Parameters = m
	return true
}
