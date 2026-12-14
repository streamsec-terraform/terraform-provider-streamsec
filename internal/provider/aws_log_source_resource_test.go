package provider

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"terraform-provider-streamsec/internal/client"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

const (
	lsStreamAccount = "64b7f9a1c2d3e4f5a6b7c8d9"
	lsSourceID      = "0123456789abcdef01234567"
	lsKey           = "arn:aws:kms:eu-west-1:123456789012:key/11111111-2222-3333-4444-555555555555"
	lsOtherKey      = "arn:aws:kms:eu-west-1:999999999999:key/11111111-2222-3333-4444-555555555555"
	lsTopic         = "arn:aws:sns:eu-west-1:123456789012:aws-controltower-AllConfigNotifications"
	lsCreateKey     = "POST /trpc/integrations.log_sources.create"
	lsRemoveKey     = "POST /trpc/integrations.log_sources.remove"
	lsListKey       = "GET /trpc/integrations.log_sources.list"
	lsCheckKey      = "POST /trpc/integrations.log_sources.checkBucket"
	lsReadStackKey  = "GET /trpc/integrations.log_sources.readStack"
)

func lsCreated(links string) fakeResponse {
	return trpcOK(`{"source":{"id":"` + lsSourceID + `","kind":"bucket","kms_key_arn":null,"stack":{"name":"StreamSecurity-Logs-abc123def456","aws_account_id":"123456789012","region":"eu-west-1"}},"links":` + links + `}`)
}

func lsLinks(link string) string {
	return `[{"kind":"log_stack","stack_name":"StreamSecurity-Logs-abc123def456","aws_account_id":"123456789012","region":"eu-west-1","url":"` + link + `"}]`
}

func lsComputedUnknown(m *AWSLogSourceResourceModel) {
	m.ID = types.StringUnknown()
	m.StackName = types.StringUnknown()
	m.StackRegion = types.StringUnknown()
	m.StackAccountID = types.StringUnknown()
	m.TemplateURL = types.StringUnknown()
	m.Parameters = types.MapUnknown(types.StringType)
}

// lsPlan is a planned create: defaults applied, computed values unknown.
func lsPlan(kind string) AWSLogSourceResourceModel {
	m := AWSLogSourceResourceModel{
		Kind:           types.StringValue(kind),
		AccountID:      types.StringNull(),
		OrganizationID: types.StringNull(),
		OUIDs:          types.ListNull(types.StringType),
		Regions:        types.ListNull(types.StringType),
		Bucket:         types.StringNull(),
		Region:         types.StringNull(),
		Read:           types.StringValue("all"),
		Folders:        types.ListNull(types.StringType),
		KmsKeyArn:      types.StringUnknown(),
		DeliveryMode:   types.StringValue("eventbridge"),
		TopicArn:       types.StringNull(),
		EksAuditFiles:  types.BoolValue(false),
		FindKmsKey:     types.BoolValue(true),
		RetryToken:     types.StringNull(),
	}
	lsComputedUnknown(&m)
	switch kind {
	case "bucket":
		m.AccountID = types.StringValue(lsStreamAccount)
		m.Bucket = types.StringValue("logs")
		m.Region = types.StringValue("eu-west-1")
	case "eks_account":
		m.AccountID = types.StringValue(lsStreamAccount)
		m.Regions = strList("us-east-1")
	case "eks_org":
		m.OUIDs = strList("ou-ab12-cdef5678")
		m.Regions = strList("us-east-1")
	}
	return m
}

// lsConfigOf is the config behind a plan: computed values null.
func lsConfigOf(plan AWSLogSourceResourceModel) AWSLogSourceResourceModel {
	c := plan
	for _, v := range []*types.String{&c.ID, &c.StackName, &c.StackRegion, &c.StackAccountID, &c.TemplateURL} {
		*v = types.StringNull()
	}
	if c.KmsKeyArn.IsUnknown() {
		c.KmsKeyArn = types.StringNull()
	}
	c.Parameters = types.MapNull(types.StringType)
	return c
}

func lsState(kind string) AWSLogSourceResourceModel {
	m := lsPlan(kind)
	m.ID = types.StringValue(lsSourceID)
	m.KmsKeyArn = types.StringNull()
	if kind == "bucket" {
		m.KmsKeyArn = types.StringValue(lsKey)
	}
	m.StackName = types.StringValue("StreamSecurity-Logs-abc123def456")
	m.StackRegion = types.StringValue("eu-west-1")
	m.StackAccountID = types.StringValue("123456789012")
	m.TemplateURL = types.StringValue("https://b.s3.amazonaws.com/log-stack.yaml")
	m.Parameters = types.MapValueMust(types.StringType, map[string]attr.Value{"SourceId": types.StringValue(lsSourceID)})
	return m
}

func runLogSourceModifyPlan(t *testing.T, seq map[string][]fakeResponse, plan AWSLogSourceResourceModel, prior *AWSLogSourceResourceModel) (AWSLogSourceResourceModel, diag.Diagnostics, *orgFake) {
	old := bucketCheckRetryDelay
	bucketCheckRetryDelay = time.Millisecond
	t.Cleanup(func() { bucketCheckRetryDelay = old })
	t.Helper()
	f, c := newOrgFake(t, seq)
	r := NewAWSLogSourceResource()
	s := configured(t, r, c)
	req := resource.ModifyPlanRequest{Config: configOf(t, s, lsConfigOf(plan)), Plan: planOf(t, s, plan), State: nullState(s)}
	if prior != nil {
		req.State = stateOf(t, s, *prior)
	}
	resp := &resource.ModifyPlanResponse{Plan: planOf(t, s, plan)}
	r.(resource.ResourceWithModifyPlan).ModifyPlan(context.Background(), req, resp)
	var got AWSLogSourceResourceModel
	if !resp.Diagnostics.HasError() {
		requireNoDiags(t, resp.Plan.Get(context.Background(), &got))
	}
	return got, resp.Diagnostics, f
}

func lsRequireWarning(t *testing.T, diags diag.Diagnostics, want ...string) {
	t.Helper()
	if diags.HasError() || len(diags.Warnings()) == 0 {
		t.Fatalf("want only warnings, got: %s", diagsText(diags))
	}
	text := diagsText(diags.Warnings())
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("warning %q does not mention %q", text, w)
		}
	}
}

func TestLogSourceCreateBucket(t *testing.T) {
	cases := []struct {
		name  string
		edit  func(*AWSLogSourceResourceModel)
		check func(t *testing.T, body map[string]interface{})
	}{
		{"eventbridge", func(m *AWSLogSourceResourceModel) { m.KmsKeyArn = types.StringValue(lsKey) }, func(t *testing.T, body map[string]interface{}) {
			want := `{"account_id":"` + lsStreamAccount + `","bucket":"logs","delivery_mode":"eventbridge","eks_audit_files":false,"kind":"bucket","kms_key_arn":"` + lsKey + `","read":{"folders":[],"mode":"all"},"region":"eu-west-1"}`
			if got := jsonOf(t, body); got != want {
				t.Errorf("body = %s\nwant   %s", got, want)
			}
		}},
		{"controltower", func(m *AWSLogSourceResourceModel) {
			m.DeliveryMode = types.StringValue("controltower")
			m.TopicArn = types.StringValue(lsTopic)
			m.KmsKeyArn = types.StringNull()
		}, func(t *testing.T, body map[string]interface{}) {
			if _, ok := body["delivery_mode"]; ok {
				t.Errorf("delivery_mode sent: %v", body)
			}
			if _, ok := body["kms_key_arn"]; ok {
				t.Errorf("null kms_key_arn sent: %v", body)
			}
			if body["control_tower_topic_arn"] != lsTopic || body["sns_topic_arn"] != nil {
				t.Errorf("body = %v", body)
			}
		}},
		{"sns with folders", func(m *AWSLogSourceResourceModel) {
			m.DeliveryMode = types.StringValue("sns")
			m.TopicArn = types.StringValue(lsTopic)
			m.Read = types.StringValue("skip")
			m.Folders = strList("tmp/")
			m.KmsKeyArn = types.StringNull()
		}, func(t *testing.T, body map[string]interface{}) {
			if body["delivery_mode"] != "sns" || body["sns_topic_arn"] != lsTopic || body["control_tower_topic_arn"] != nil {
				t.Errorf("body = %v", body)
			}
			if got := jsonOf(t, body["read"]); got != `{"folders":["tmp/"],"mode":"skip"}` {
				t.Errorf("read = %s", got)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, c := newOrgFake(t, map[string][]fakeResponse{lsCreateKey: {lsCreated(lsLinks(testLogSourceLink))}})
			r := NewAWSLogSourceResource()
			s := configured(t, r, c)
			plan := lsPlan("bucket")
			tc.edit(&plan)

			state, diags := doCreate(t, r, s, plan)
			requireNoDiags(t, diags)

			tc.check(t, f.bodyOf("create", 0))
			var got AWSLogSourceResourceModel
			getState(t, state, &got)
			if got.ID.ValueString() != lsSourceID || got.StackName.ValueString() != "StreamSecurity-Logs-abc123def456" ||
				got.StackRegion.ValueString() != "eu-west-1" || got.StackAccountID.ValueString() != "123456789012" ||
				got.TemplateURL.ValueString() != "https://b.s3.amazonaws.com/log-stack.yaml" {
				t.Errorf("state = %+v", got)
			}
			params := got.Parameters.Elements()
			if params["SourceId"] != types.StringValue(lsSourceID) || params["CollectionToken"] != types.StringValue("tok") {
				t.Errorf("parameters = %v", params)
			}
			if !got.KmsKeyArn.Equal(plan.KmsKeyArn) {
				t.Errorf("kms_key_arn = %v, want %v", got.KmsKeyArn, plan.KmsKeyArn)
			}
		})
	}
}

func TestLogSourceCreateEksBodies(t *testing.T) {
	cases := map[string]string{
		"eks_account": `{"account_id":"` + lsStreamAccount + `","kind":"eks_account","regions":["us-east-1"]}`,
		"eks_org":     `{"kind":"eks_org","ou_ids":["ou-ab12-cdef5678"],"regions":["us-east-1"]}`,
	}
	for kind, want := range cases {
		t.Run(kind, func(t *testing.T) {
			f, c := newOrgFake(t, map[string][]fakeResponse{lsCreateKey: {lsCreated(lsLinks(testLogSourceLink))}})
			r := NewAWSLogSourceResource()
			s := configured(t, r, c)
			plan := lsPlan(kind)
			plan.KmsKeyArn = types.StringNull()
			_, diags := doCreate(t, r, s, plan)
			requireNoDiags(t, diags)
			if got := jsonOf(t, f.bodyOf("create", 0)); got != want {
				t.Errorf("body = %s\nwant   %s", got, want)
			}
		})
	}
}

func TestLogSourceCreateNoLinkRemovesSource(t *testing.T) {
	for name, links := range map[string]string{
		"no link":        `[]`,
		"no link region": lsLinks(strings.Replace(testLogSourceLink, "?region=eu-west-1", "", 1)),
	} {
		t.Run(name, func(t *testing.T) {
			f, c := newOrgFake(t, map[string][]fakeResponse{
				lsCreateKey: {lsCreated(links)},
				lsRemoveKey: {trpcOK(`{"id":"` + lsSourceID + `","removed":"deleted","stack":null}`)},
			})
			r := NewAWSLogSourceResource()
			s := configured(t, r, c)
			_, diags := doCreate(t, r, s, lsPlan("bucket"))
			if name == "no link" {
				requireError(t, diags, "no stack link")
			} else {
				requireError(t, diags, "region")
			}
			if strings.Contains(diagsText(diags), "tok") {
				t.Errorf("error shows the token: %s", diagsText(diags))
			}
			if got := strings.Join(f.procedures(), ","); got != lsCreateKey+","+lsRemoveKey {
				t.Errorf("calls = %s", got)
			}
			if got := f.bodyOf("remove", 0)["id"]; got != lsSourceID {
				t.Errorf("remove id = %v", got)
			}
		})
	}

	t.Run("refused", func(t *testing.T) {
		f, c := newOrgFake(t, map[string][]fakeResponse{lsCreateKey: {trpcFail(412, "Bucket logs is in another region")}})
		r := NewAWSLogSourceResource()
		s := configured(t, r, c)
		_, diags := doCreate(t, r, s, lsPlan("bucket"))
		requireError(t, diags, "Bucket logs is in another region")
		if got := strings.Join(f.procedures(), ","); got != lsCreateKey {
			t.Errorf("calls = %s", got)
		}
	})
}

func TestLogSourceModifyPlanBucketCheck(t *testing.T) {
	cases := []struct {
		name      string
		facts     fakeResponse
		edit      func(*AWSLogSourceResourceModel)
		wantError []string
		wantWarn  []string
		wantKms   types.String
	}{
		{name: "listed", facts: trpcOK(`{"listed":true,"listed_source_id":"5f00000000000000000000aa"}`), wantError: []string{"5f00000000000000000000aa"}},
		{name: "elsewhere", facts: trpcOK(`{"elsewhere":{"account_id":"6500000000000000000000bb","aws_account_id":"222233334444","name":"Prod logs"}}`),
			wantError: []string{"Prod logs", "222233334444"}},
		{name: "role_failed", facts: trpcOK(`{"role_failed":true}`), wantError: []string{"role"}},
		{name: "unsupported_region", facts: trpcOK(`{"region":"me-central-1","unsupported_region":true}`), wantError: []string{"me-central-1"}},
		{name: "earlier_reader", facts: trpcOK(`{"region":"eu-west-1","aws_account_id":"123456789012","earlier_reader":{"kind":"lambda","name":"old-collector"}}`),
			wantWarn: []string{"old-collector", "twice"}, wantKms: types.StringNull()},
		{name: "control tower with eventbridge", facts: trpcOK(`{"region":"eu-west-1","aws_account_id":"123456789012","control_tower":{"topic_arn":"` + lsTopic + `"}}`),
			wantWarn: []string{lsTopic, "controltower"}, wantKms: types.StringNull()},
		{name: "kms from the check", facts: trpcOK(`{"region":"eu-west-1","aws_account_id":"123456789012","kms_key_arn":"` + lsKey + `","kms_from":"bucket"}`),
			wantKms: types.StringValue(lsKey)},
		{name: "kms in config wins", facts: trpcOK(`{"region":"eu-west-1","aws_account_id":"123456789012","kms_key_arn":"` + lsOtherKey + `","kms_from":"bucket"}`),
			edit: func(m *AWSLogSourceResourceModel) { m.KmsKeyArn = types.StringValue(lsKey) }, wantKms: types.StringValue(lsKey)},
		{name: "key in another account", facts: trpcOK(`{"region":"eu-west-1","aws_account_id":"123456789012","kms_key_arn":"` + lsOtherKey + `","kms_from":"trail"}`),
			wantWarn: []string{"999999999999", "kms_key_policy_statement"}, wantKms: types.StringValue(lsOtherKey)},
		{name: "check refused", facts: trpcFail(403, "Forbidden"), wantWarn: []string{"kms_key_arn"}, wantKms: types.StringUnknown()},
		{name: "check refused, find_kms_key off", facts: trpcFail(403, "Forbidden"), edit: func(m *AWSLogSourceResourceModel) { m.FindKmsKey = types.BoolValue(false) },
			wantWarn: []string{"kms_key_arn"}, wantKms: types.StringNull()},
		{name: "bucket not read", facts: trpcOK(`{"region":null,"aws_account_id":"123456789012","unknown":["location"]}`),
			wantWarn: []string{"could not read bucket logs", "kms_key_arn"}, wantKms: types.StringUnknown()},
		{name: "bucket not read with kms in config", facts: trpcOK(`{"region":null,"aws_account_id":"123456789012"}`),
			edit: func(m *AWSLogSourceResourceModel) { m.KmsKeyArn = types.StringValue(lsKey) }, wantKms: types.StringValue(lsKey)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := lsPlan("bucket")
			if tc.edit != nil {
				tc.edit(&plan)
			}
			got, diags, f := runLogSourceModifyPlan(t, map[string][]fakeResponse{lsCheckKey: {tc.facts}}, plan, nil)
			if want := `{"account_id":"` + lsStreamAccount + `","bucket":"logs","eks":false}`; jsonOf(t, f.bodyOf("checkBucket", 0)) != want {
				t.Errorf("checkBucket body = %s", jsonOf(t, f.bodyOf("checkBucket", 0)))
			}
			switch {
			case tc.wantError != nil:
				requireError(t, diags, tc.wantError...)
				return
			case tc.wantWarn != nil:
				lsRequireWarning(t, diags, tc.wantWarn...)
			default:
				requireNoDiags(t, diags)
			}
			if !got.KmsKeyArn.Equal(tc.wantKms) {
				t.Errorf("planned kms_key_arn = %v, want %v", got.KmsKeyArn, tc.wantKms)
			}
		})
	}
}

func TestLogSourceModifyPlanCreateWithoutCheck(t *testing.T) {
	t.Run("eks kind plans a null key", func(t *testing.T) {
		got, diags, f := runLogSourceModifyPlan(t, nil, lsPlan("eks_account"), nil)
		requireNoDiags(t, diags)
		if !got.KmsKeyArn.IsNull() || len(f.procedures()) != 0 {
			t.Errorf("kms_key_arn = %v, calls = %v", got.KmsKeyArn, f.procedures())
		}
	})
	for _, tc := range []struct {
		name string
		edit func(*AWSLogSourceResourceModel)
	}{
		{"unknown bucket", func(m *AWSLogSourceResourceModel) { m.Bucket = types.StringUnknown() }},
		{"unknown account (depends_on)", func(m *AWSLogSourceResourceModel) { m.AccountID = types.StringUnknown() }},
	} {
		for _, find := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, find_kms_key %v: warns, key unknown when on, null when off", tc.name, find), func(t *testing.T) {
				plan := lsPlan("bucket")
				plan.FindKmsKey = types.BoolValue(find)
				tc.edit(&plan)
				got, diags, f := runLogSourceModifyPlan(t, nil, plan, nil)
				if diags.HasError() || diags.WarningsCount() != 1 || diags.Warnings()[0].Summary() != "Bucket not checked" {
					t.Fatalf("diags = %v", diags)
				}
				if got.KmsKeyArn.IsUnknown() != find || (!find && !got.KmsKeyArn.IsNull()) || len(f.procedures()) != 0 {
					t.Errorf("kms_key_arn = %v, calls = %v", got.KmsKeyArn, f.procedures())
				}
			})
		}
	}
	t.Run("unknown account keeps a set key, no warning", func(t *testing.T) {
		plan := lsPlan("bucket")
		plan.AccountID = types.StringUnknown()
		plan.KmsKeyArn = types.StringValue(lsKey)
		got, diags, f := runLogSourceModifyPlan(t, nil, plan, nil)
		requireNoDiags(t, diags)
		if !got.KmsKeyArn.Equal(types.StringValue(lsKey)) || len(f.procedures()) != 0 {
			t.Errorf("kms_key_arn = %v, calls = %v", got.KmsKeyArn, f.procedures())
		}
	})
}

func TestLogSourceCreateWarnsOnKeyFoundByStream(t *testing.T) {
	created := trpcOK(`{"source":{"id":"` + lsSourceID + `","kind":"bucket","kms_key_arn":"` + lsKey + `","stack":{"name":"StreamSecurity-Logs-abc123def456","aws_account_id":"123456789012","region":"eu-west-1"}},"links":` + lsLinks(testLogSourceLink) + `}`)
	_, c := newOrgFake(t, map[string][]fakeResponse{lsCreateKey: {created}})
	r := NewAWSLogSourceResource()
	s := configured(t, r, c)
	plan := lsPlan("bucket")
	plan.KmsKeyArn = types.StringNull()

	state, diags := doCreate(t, r, s, plan)
	if diags.HasError() || diags.WarningsCount() != 1 || diags.Warnings()[0].Summary() != "KMS key not given" {
		t.Fatalf("diags = %v", diags)
	}
	var got AWSLogSourceResourceModel
	getState(t, state, &got)
	if !got.KmsKeyArn.IsNull() {
		t.Errorf("kms_key_arn = %v, want null as planned", got.KmsKeyArn)
	}
}

func TestLogSourceModifyPlanSkipsCheckOnUpdateAndReplace(t *testing.T) {
	t.Run("update", func(t *testing.T) {
		prior := lsState("bucket")
		plan := prior
		plan.Read = types.StringValue("skip")
		plan.Folders = strList("tmp/")
		got, diags, f := runLogSourceModifyPlan(t, nil, plan, &prior)
		requireNoDiags(t, diags)
		if len(f.procedures()) != 0 {
			t.Errorf("calls = %v", f.procedures())
		}
		if !got.TemplateURL.Equal(prior.TemplateURL) || !got.KmsKeyArn.Equal(prior.KmsKeyArn) {
			t.Errorf("plan = %+v", got)
		}
	})

	t.Run("replace keeps the key", func(t *testing.T) {
		planned := lsReplacePlan(t, nil, map[string]tftypes.Value{
			"kind": str("bucket"), "account_id": str(lsStreamAccount), "bucket": str("logs"), "region": str("eu-west-1"),
			"eks_audit_files": tftypes.NewValue(tftypes.Bool, true),
		}, "eks_audit_files")
		if !planned["kms_key_arn"].Equal(str(lsKey)) {
			t.Errorf("planned kms_key_arn = %v, want the prior value", planned["kms_key_arn"])
		}
		if planned["id"].IsKnown() {
			t.Errorf("planned id = %v, want unknown for the new object", planned["id"])
		}
	})
	t.Run("replace with another bucket checks it", func(t *testing.T) {
		f, c := newOrgFake(t, map[string][]fakeResponse{lsCheckKey: {
			trpcOK(`{"region":"eu-west-1","aws_account_id":"123456789012","listed":false,"kms_key_arn":"` + lsOtherKey + `","kms_from":"bucket"}`),
		}})
		planned := lsReplacePlan(t, c, map[string]tftypes.Value{
			"kind": str("bucket"), "account_id": str(lsStreamAccount), "bucket": str("other-logs"), "region": str("eu-west-1"),
		}, "bucket")
		if got := strings.Join(f.procedures(), ","); got != lsCheckKey {
			t.Errorf("calls = %s, want one checkBucket", got)
		}
		if body := f.bodyOf("checkBucket", 0); body["bucket"] != "other-logs" {
			t.Errorf("checkBucket body = %v", body)
		}
		if !planned["kms_key_arn"].Equal(str(lsOtherKey)) {
			t.Errorf("planned kms_key_arn = %v, want the new bucket's key", planned["kms_key_arn"])
		}
	})
	t.Run("replace with a new account id: the old source listing the bucket is no error", func(t *testing.T) {
		f, c := newOrgFake(t, map[string][]fakeResponse{lsCheckKey: {
			trpcOK(`{"region":"eu-west-1","listed":true,"listed_source_id":"` + lsSourceID + `"}`),
		}})
		planned := lsReplacePlan(t, c, map[string]tftypes.Value{
			"kind": str("bucket"), "account_id": str("ffffffffffffffffffffffff"), "bucket": str("logs"), "region": str("eu-west-1"),
		}, "account_id")
		if got := strings.Join(f.procedures(), ","); got != lsCheckKey {
			t.Errorf("calls = %s, want one checkBucket", got)
		}
		if !planned["kms_key_arn"].Equal(str(lsKey)) {
			t.Errorf("planned kms_key_arn = %v, want the prior key", planned["kms_key_arn"])
		}
	})
	t.Run("replace with a new account id: another source listing the bucket is an error", func(t *testing.T) {
		_, c := newOrgFake(t, map[string][]fakeResponse{lsCheckKey: {
			trpcOK(`{"region":"eu-west-1","listed":true,"listed_source_id":"aaaaaaaaaaaaaaaaaaaaaaaa"}`),
		}})
		r := NewAWSLogSourceResource()
		configured(t, r, c)
		plan := lsPlan("bucket")
		var diags diag.Diagnostics
		if _, ok := r.(*AWSLogSourceResource).checkBucket(context.Background(), plan, lsSourceID, &diags); ok || !diags.HasError() {
			t.Fatalf("ok = %v, diags = %v", ok, diags)
		}
	})
	t.Run("replace to an eks kind drops the key", func(t *testing.T) {
		planned := lsReplacePlan(t, nil, map[string]tftypes.Value{
			"kind": str("eks_account"), "account_id": str(lsStreamAccount), "regions": lsStrList("us-east-1"),
		}, "kind")
		if !planned["kms_key_arn"].Equal(nullStr) {
			t.Errorf("planned kms_key_arn = %v, want null", planned["kms_key_arn"])
		}
	})
}

// lsReplacePlan plans a replace of lsProtocolState through the provider server, as Terraform
// does: once with the prior state, then for the new object with a null prior state and the
// first plan's private data. It returns the second planned state.
func lsReplacePlan(t *testing.T, c *client.Client, configAttrs map[string]tftypes.Value, wantReplace string) map[string]tftypes.Value {
	t.Helper()
	server, resp := protocolServer(t)
	if c != nil {
		server = providerserver.NewProtocol6(&lsFakeClientProvider{New("test")().(*StreamsecProvider), c})()
		resp, _ = server.GetProviderSchema(context.Background(), &tfprotov6.GetProviderSchemaRequest{})
		pv := resp.Provider.ValueType()
		cfg, err := tfprotov6.NewDynamicValue(pv, tftypes.NewValue(pv, nil))
		if err != nil {
			t.Fatal(err)
		}
		configured, err := server.ConfigureProvider(context.Background(), &tfprotov6.ConfigureProviderRequest{Config: &cfg})
		if err != nil {
			t.Fatal(err)
		}
		requireNoProtocolErrors(t, configured.Diagnostics)
	}
	schema := resp.ResourceSchemas["streamsec_aws_log_source"]
	prior := lsProtocolState()
	config := lsProtocolAttrs(configAttrs)
	// Terraform's proposed value: config, with prior values for computed attributes the config leaves null.
	proposed := lsProtocolAttrs(nil)
	for k, v := range config {
		proposed[k] = v
	}
	for _, k := range []string{"id", "read", "kms_key_arn", "delivery_mode", "eks_audit_files", "stack_name", "stack_region", "stack_account_id", "template_url", "parameters"} {
		if config[k].IsNull() {
			proposed[k] = prior[k]
		}
	}
	first, err := server.PlanResourceChange(context.Background(), &tfprotov6.PlanResourceChangeRequest{
		TypeName:         "streamsec_aws_log_source",
		PriorState:       objectValue(t, schema, prior),
		ProposedNewState: objectValue(t, schema, proposed),
		Config:           objectValue(t, schema, config),
	})
	if err != nil {
		t.Fatal(err)
	}
	requireNoProtocolErrors(t, first.Diagnostics)
	var replaced bool
	for _, p := range first.RequiresReplace {
		replaced = replaced || p.Equal(tftypes.NewAttributePath().WithAttributeName(wantReplace))
	}
	if !replaced {
		t.Fatalf("RequiresReplace = %v, want %s", first.RequiresReplace, wantReplace)
	}

	second, err := server.PlanResourceChange(context.Background(), &tfprotov6.PlanResourceChangeRequest{
		TypeName:         "streamsec_aws_log_source",
		PriorState:       lsNullObject(t, schema),
		ProposedNewState: objectValue(t, schema, config),
		Config:           objectValue(t, schema, config),
		PriorPrivate:     first.PlannedPrivate,
	})
	if err != nil {
		t.Fatal(err)
	}
	requireNoProtocolErrors(t, second.Diagnostics)
	return lsProtocolValues(t, schema, second.PlannedState)
}

func TestLogSourceRetryTokenUpdate(t *testing.T) {
	t.Run("plan", func(t *testing.T) {
		prior := lsState("eks_account")
		plan := prior
		plan.RetryToken = types.StringValue("1")
		got, diags, _ := runLogSourceModifyPlan(t, nil, plan, &prior)
		requireNoDiags(t, diags)
		if !got.TemplateURL.IsUnknown() || !got.StackName.Equal(prior.StackName) {
			t.Errorf("plan = %+v", got)
		}
	})

	t.Run("eks_org without organization_id", func(t *testing.T) {
		prior := lsState("eks_org")
		plan := prior
		plan.RetryToken = types.StringValue("1")
		_, diags, _ := runLogSourceModifyPlan(t, nil, plan, &prior)
		requireError(t, diags, "organization_id")

		prior.OrganizationID = types.StringValue(lsStreamAccount)
		plan.OrganizationID = prior.OrganizationID
		got, diags, _ := runLogSourceModifyPlan(t, nil, plan, &prior)
		requireNoDiags(t, diags)
		if !got.TemplateURL.IsUnknown() {
			t.Errorf("template_url = %v, want unknown", got.TemplateURL)
		}
	})

	t.Run("eks_org without organization_id, unknown token", func(t *testing.T) {
		prior := lsState("eks_org")
		plan := prior
		plan.RetryToken = types.StringUnknown()
		got, diags, _ := runLogSourceModifyPlan(t, nil, plan, &prior)
		requireNoDiags(t, diags)
		if !got.TemplateURL.IsUnknown() {
			t.Errorf("template_url = %v, want unknown", got.TemplateURL)
		}
	})

	found := func(latest string) fakeResponse {
		return trpcOK(`{"state":"found","stack":{"stack_state":"failed","status":"UPDATE_ROLLBACK_COMPLETE","failure":null,"latest":` + latest + `,"instances":[]}}`)
	}
	cases := []struct {
		name      string
		answer    fakeResponse
		wantError string
	}{
		{"newest template", found(`{"version":"4","template_url":"https://b.s3.amazonaws.com/eks-audit-v4.yaml"}`), ""},
		{"no latest", found(`null`), "Stream has no published template"},
		{"stack not found", trpcOK(`{"state":"none","stack":null}`), "stack"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, c := newOrgFake(t, map[string][]fakeResponse{lsReadStackKey: {tc.answer}})
			r := NewAWSLogSourceResource()
			s := configured(t, r, c)
			prior := lsState("eks_account")
			plan := prior
			plan.RetryToken = types.StringValue("1")
			plan.TemplateURL = types.StringUnknown()

			state, diags := doUpdate(t, r, s, prior, plan)

			if got := strings.Join(f.procedures(), ","); got != lsReadStackKey {
				t.Errorf("calls = %s", got)
			}
			if tc.wantError != "" {
				requireError(t, diags, tc.wantError)
				return
			}
			requireNoDiags(t, diags)
			var got AWSLogSourceResourceModel
			getState(t, state, &got)
			if got.TemplateURL.ValueString() != "https://b.s3.amazonaws.com/eks-audit-v4.yaml" || got.RetryToken.ValueString() != "1" {
				t.Errorf("state = %+v", got)
			}
		})
	}
}

func TestLogSourceReadAndDelete(t *testing.T) {
	t.Run("read keeps a listed source", func(t *testing.T) {
		_, c := newOrgFake(t, map[string][]fakeResponse{lsListKey: {trpcOK(`[{"id":"` + lsSourceID + `","kind":"bucket","kms_key_arn":null,"stack":null}]`)}})
		r := NewAWSLogSourceResource()
		s := configured(t, r, c)
		prior := lsState("bucket")
		state, diags := doRead(t, r, s, prior)
		requireNoDiags(t, diags)
		var got AWSLogSourceResourceModel
		getState(t, state, &got)
		if !got.KmsKeyArn.Equal(prior.KmsKeyArn) || !got.Read.Equal(prior.Read) || got.ID.ValueString() != lsSourceID {
			t.Errorf("state = %+v", got)
		}
	})
	t.Run("read removes a missing source", func(t *testing.T) {
		_, c := newOrgFake(t, map[string][]fakeResponse{lsListKey: {trpcOK(`[{"id":"5f00000000000000000000aa","kind":"bucket","kms_key_arn":null,"stack":null}]`)}})
		r := NewAWSLogSourceResource()
		s := configured(t, r, c)
		state, diags := doRead(t, r, s, lsState("bucket"))
		requireNoDiags(t, diags)
		if !state.Raw.IsNull() {
			t.Error("state still set for a source not listed")
		}
	})
	t.Run("delete", func(t *testing.T) {
		f, c := newOrgFake(t, map[string][]fakeResponse{lsRemoveKey: {trpcOK(`{"id":"` + lsSourceID + `","removed":"deleted","stack":null}`)}})
		r := NewAWSLogSourceResource()
		s := configured(t, r, c)
		requireNoDiags(t, doDelete(t, r, s, lsState("bucket")))
		if got := jsonOf(t, f.bodyOf("remove", 0)); got != `{"id":"`+lsSourceID+`"}` {
			t.Errorf("remove body = %s", got)
		}
	})
	t.Run("delete of a removed source", func(t *testing.T) {
		_, c := newOrgFake(t, map[string][]fakeResponse{lsRemoveKey: {trpcFail(404, "Log source not found")}})
		r := NewAWSLogSourceResource()
		s := configured(t, r, c)
		requireNoDiags(t, doDelete(t, r, s, lsState("bucket")))
	})
	t.Run("delete failure", func(t *testing.T) {
		_, c := newOrgFake(t, map[string][]fakeResponse{lsRemoveKey: {trpcFail(500, "boom")}})
		r := NewAWSLogSourceResource()
		s := configured(t, r, c)
		requireError(t, doDelete(t, r, s, lsState("bucket")), "boom")
	})
}

func lsRegionsPlan(t *testing.T, kind string) []*tftypes.AttributePath {
	t.Helper()
	server, resp := protocolServer(t)
	schema := resp.ResourceSchemas["streamsec_aws_log_source"]
	prior := lsProtocolState()
	prior["kind"] = str(kind)
	prior["bucket"], prior["region"], prior["kms_key_arn"] = nullStr, nullStr, nullStr
	prior["regions"] = lsStrList("us-east-1")
	if kind == "eks_org" {
		prior["account_id"] = nullStr
		prior["ou_ids"] = lsStrList("ou-ab12-cdef5678")
	}
	next := lsProtocolAttrs(nil)
	for k, v := range prior {
		next[k] = v
	}
	next["regions"] = lsStrList("us-east-1", "eu-west-1")
	config := lsProtocolAttrs(map[string]tftypes.Value{
		"kind": next["kind"], "account_id": next["account_id"], "ou_ids": next["ou_ids"], "regions": next["regions"],
	})
	out, err := server.PlanResourceChange(context.Background(), &tfprotov6.PlanResourceChangeRequest{
		TypeName:         "streamsec_aws_log_source",
		PriorState:       objectValue(t, schema, prior),
		ProposedNewState: objectValue(t, schema, next),
		Config:           objectValue(t, schema, config),
	})
	if err != nil {
		t.Fatal(err)
	}
	requireNoProtocolErrors(t, out.Diagnostics)
	return out.RequiresReplace
}

func TestLogSourceEksOrgRegionsReplace(t *testing.T) {
	got := lsRegionsPlan(t, "eks_org")
	if len(got) != 1 || !got[0].Equal(tftypes.NewAttributePath().WithAttributeName("regions")) {
		t.Errorf("RequiresReplace = %v, want [regions]", got)
	}
}

func TestLogSourceEksAccountRegionsInPlace(t *testing.T) {
	if got := lsRegionsPlan(t, "eks_account"); len(got) != 0 {
		t.Errorf("RequiresReplace = %v, want an update in place", got)
	}

	f, c := newOrgFake(t, nil)
	r := NewAWSLogSourceResource()
	s := configured(t, r, c)
	prior := lsState("eks_account")
	plan := prior
	plan.Regions = strList("us-east-1", "eu-west-1")
	state, diags := doUpdate(t, r, s, prior, plan)
	requireNoDiags(t, diags)
	if len(f.procedures()) != 0 {
		t.Errorf("calls = %v", f.procedures())
	}
	var got AWSLogSourceResourceModel
	getState(t, state, &got)
	if strings.Join(listStrings(t, got.Regions), ",") != "us-east-1,eu-west-1" || !got.TemplateURL.Equal(prior.TemplateURL) {
		t.Errorf("state = %+v", got)
	}
}

func TestLogSourceValidateConfig(t *testing.T) {
	server, resp := protocolServer(t)
	schema := resp.ResourceSchemas["streamsec_aws_log_source"]
	for _, a := range schema.Block.Attributes {
		if a.Name == "parameters" && !a.Sensitive {
			t.Error("parameters is not sensitive")
		}
	}

	bucket := func(over map[string]tftypes.Value) map[string]tftypes.Value {
		attrs := map[string]tftypes.Value{"kind": str("bucket"), "account_id": str(lsStreamAccount), "bucket": str("logs"), "region": str("eu-west-1")}
		for k, v := range over {
			attrs[k] = v
		}
		return lsProtocolAttrs(attrs)
	}
	eksAccount := func(over map[string]tftypes.Value) map[string]tftypes.Value {
		attrs := map[string]tftypes.Value{"kind": str("eks_account"), "account_id": str(lsStreamAccount), "regions": lsStrList("us-east-1")}
		for k, v := range over {
			attrs[k] = v
		}
		return lsProtocolAttrs(attrs)
	}
	eksOrg := func(over map[string]tftypes.Value) map[string]tftypes.Value {
		attrs := map[string]tftypes.Value{"kind": str("eks_org"), "ou_ids": lsStrList("r-ab12"), "regions": lsStrList("us-east-1")}
		for k, v := range over {
			attrs[k] = v
		}
		return lsProtocolAttrs(attrs)
	}
	many := func(n int) tftypes.Value {
		folders := make([]string, n)
		for i := range folders {
			folders[i] = "f" + itoa(i) + "/"
		}
		return lsStrList(folders...)
	}

	cases := []struct {
		name      string
		attrs     map[string]tftypes.Value
		wantError string
	}{
		{"bucket ok", bucket(nil), ""},
		{"eks_account ok", eksAccount(nil), ""},
		{"eks_org ok", eksOrg(map[string]tftypes.Value{"organization_id": str(lsStreamAccount)}), ""},
		{"kind unknown value", bucket(map[string]tftypes.Value{"kind": str("log_group")}), "kind"},
		{"bucket needs bucket", bucket(map[string]tftypes.Value{"bucket": nullStr}), "bucket"},
		{"bucket needs region", bucket(map[string]tftypes.Value{"region": nullStr}), "region"},
		{"bucket needs account_id", bucket(map[string]tftypes.Value{"account_id": nullStr}), "account_id"},
		{"bucket refuses regions", bucket(map[string]tftypes.Value{"regions": lsStrList("us-east-1")}), "regions"},
		{"bucket refuses ou_ids", bucket(map[string]tftypes.Value{"ou_ids": lsStrList("r-ab12")}), "ou_ids"},
		{"bucket refuses organization_id", bucket(map[string]tftypes.Value{"organization_id": str(lsStreamAccount)}), "organization_id"},
		{"eks_account refuses bucket", eksAccount(map[string]tftypes.Value{"bucket": str("logs")}), "bucket"},
		{"eks_account refuses read", eksAccount(map[string]tftypes.Value{"read": str("all")}), "read"},
		{"eks_account refuses kms_key_arn", eksAccount(map[string]tftypes.Value{"kms_key_arn": str(lsKey)}), "kms_key_arn"},
		{"eks_account needs regions", eksAccount(map[string]tftypes.Value{"regions": lsNullList}), "regions"},
		{"eks_org refuses account_id", eksOrg(map[string]tftypes.Value{"account_id": str(lsStreamAccount)}), "account_id"},
		{"eks_org refuses eks_audit_files", eksOrg(map[string]tftypes.Value{"eks_audit_files": tftypes.NewValue(tftypes.Bool, true)}), "eks_audit_files"},
		{"eks_org needs ou_ids", eksOrg(map[string]tftypes.Value{"ou_ids": lsNullList}), "ou_ids"},
		{"bad ou id", eksOrg(map[string]tftypes.Value{"ou_ids": lsStrList("Security")}), "ou_ids"},
		{"bad account id", bucket(map[string]tftypes.Value{"account_id": str("123456789012")}), "account_id"},
		{"bad bucket name", bucket(map[string]tftypes.Value{"bucket": str("Logs_Bucket")}), "bucket"},
		{"kms alias refused", bucket(map[string]tftypes.Value{"kms_key_arn": str("arn:aws:kms:eu-west-1:123456789012:alias/logs")}), "kms_key_arn"},
		{"bad topic", bucket(map[string]tftypes.Value{"delivery_mode": str("sns"), "topic_arn": str("my-topic")}), "topic_arn"},
		{"read all with folders", bucket(map[string]tftypes.Value{"folders": lsStrList("a/")}), "folders"},
		{"read only without folders", bucket(map[string]tftypes.Value{"read": str("only")}), "folders"},
		{"only takes 10", bucket(map[string]tftypes.Value{"read": str("only"), "folders": many(10)}), ""},
		{"only over 10", bucket(map[string]tftypes.Value{"read": str("only"), "folders": many(11)}), "folders"},
		{"skip takes 100", bucket(map[string]tftypes.Value{"read": str("skip"), "folders": many(100)}), ""},
		{"skip over 100", bucket(map[string]tftypes.Value{"read": str("skip"), "folders": many(101)}), "folders"},
		{"sns needs topic_arn", bucket(map[string]tftypes.Value{"delivery_mode": str("sns")}), "topic_arn"},
		{"controltower needs topic_arn", bucket(map[string]tftypes.Value{"delivery_mode": str("controltower")}), "topic_arn"},
		{"controltower reads all", bucket(map[string]tftypes.Value{"delivery_mode": str("controltower"), "topic_arn": str(lsTopic), "read": str("skip"), "folders": lsStrList("a/")}), "read"},
		{"sns ok", bucket(map[string]tftypes.Value{"delivery_mode": str("sns"), "topic_arn": str(lsTopic)}), ""},
		{"eventbridge refuses topic_arn", bucket(map[string]tftypes.Value{"topic_arn": str(lsTopic)}), "topic_arn"},
		{"sqs refuses topic_arn", bucket(map[string]tftypes.Value{"delivery_mode": str("sqs"), "topic_arn": str(lsTopic)}), "topic_arn"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := server.ValidateResourceConfig(context.Background(), &tfprotov6.ValidateResourceConfigRequest{
				TypeName: "streamsec_aws_log_source",
				Config:   objectValue(t, schema, tc.attrs),
			})
			if err != nil {
				t.Fatalf("ValidateResourceConfig: %s", err)
			}
			errs := protocolErrors(out.Diagnostics)
			if tc.wantError == "" {
				if errs != "" {
					t.Fatalf("unexpected errors: %s", errs)
				}
				return
			}
			var onAttr bool
			for _, d := range out.Diagnostics {
				if d.Severity == tfprotov6.DiagnosticSeverityError && d.Attribute != nil && len(d.Attribute.Steps()) > 0 &&
					d.Attribute.Steps()[0] == tftypes.AttributeName(tc.wantError) {
					onAttr = true
				}
			}
			if !onAttr {
				t.Fatalf("want an error on %s, got: %q", tc.wantError, errs)
			}
		})
	}
}

var lsListType = tftypes.List{ElementType: tftypes.String}
var lsNullList = tftypes.NewValue(lsListType, nil)

func lsStrList(values ...string) tftypes.Value {
	elements := make([]tftypes.Value, len(values))
	for i, v := range values {
		elements[i] = str(v)
	}
	return tftypes.NewValue(lsListType, elements)
}

// lsProtocolAttrs is every attribute null, then over.
func lsProtocolAttrs(over map[string]tftypes.Value) map[string]tftypes.Value {
	attrs := map[string]tftypes.Value{
		"id": nullStr, "kind": nullStr, "account_id": nullStr, "organization_id": nullStr, "ou_ids": lsNullList,
		"regions": lsNullList, "bucket": nullStr, "region": nullStr, "read": nullStr, "folders": lsNullList,
		"kms_key_arn": nullStr, "delivery_mode": nullStr, "topic_arn": nullStr,
		"eks_audit_files": tftypes.NewValue(tftypes.Bool, nil), "find_kms_key": tftypes.NewValue(tftypes.Bool, nil),
		"retry_token": nullStr, "stack_name": nullStr,
		"stack_region": nullStr, "stack_account_id": nullStr, "template_url": nullStr,
		"parameters": tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, nil),
	}
	for k, v := range over {
		attrs[k] = v
	}
	return attrs
}

func lsProtocolState() map[string]tftypes.Value {
	return lsProtocolAttrs(map[string]tftypes.Value{
		"id": str(lsSourceID), "kind": str("bucket"), "account_id": str(lsStreamAccount), "bucket": str("logs"),
		"region": str("eu-west-1"), "read": str("all"), "kms_key_arn": str(lsKey), "delivery_mode": str("eventbridge"),
		"eks_audit_files": tftypes.NewValue(tftypes.Bool, false), "stack_name": str("StreamSecurity-Logs-abc123def456"),
		"stack_region": str("eu-west-1"), "stack_account_id": str("123456789012"),
		"template_url": str("https://b.s3.amazonaws.com/log-stack.yaml"),
		"parameters":   tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, map[string]tftypes.Value{"SourceId": str(lsSourceID)}),
	})
}

func lsNullObject(t *testing.T, schema *tfprotov6.Schema) *tfprotov6.DynamicValue {
	t.Helper()
	dv, err := tfprotov6.NewDynamicValue(schema.ValueType(), tftypes.NewValue(schema.ValueType(), nil))
	if err != nil {
		t.Fatal(err)
	}
	return &dv
}

func lsProtocolValues(t *testing.T, schema *tfprotov6.Schema, dv *tfprotov6.DynamicValue) map[string]tftypes.Value {
	t.Helper()
	v, err := dv.Unmarshal(schema.ValueType())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]tftypes.Value{}
	if err := v.As(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// lsFakeClientProvider is the provider with its Configure giving resources c.
type lsFakeClientProvider struct {
	*StreamsecProvider
	c *client.Client
}

func (p *lsFakeClientProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	resp.ResourceData = p.c
	resp.DataSourceData = p.c
}

// find_kms_key = false: the check still runs, but the key is never filled, so a plan made again at apply
// (when an unknown account became known) gives the same null as the first plan.
func TestLogSourceModifyPlanFindKmsKeyOff(t *testing.T) {
	plan := lsPlan("bucket")
	plan.FindKmsKey = types.BoolValue(false)
	got, diags, f := runLogSourceModifyPlan(t, map[string][]fakeResponse{lsCheckKey: {
		trpcOK(`{"region":"eu-west-1","aws_account_id":"123456789012","kms_key_arn":"` + lsKey + `","kms_from":"bucket"}`),
	}}, plan, nil)
	if diags.HasError() || len(diags.Warnings()) != 1 || diags.Warnings()[0].Summary() != "KMS key not used" || !strings.Contains(diags.Warnings()[0].Detail(), lsKey) {
		t.Errorf("diags = %v", diags)
	}
	if !got.KmsKeyArn.IsNull() || len(f.procedures()) != 1 {
		t.Errorf("kms_key_arn = %v, calls = %v", got.KmsKeyArn, f.procedures())
	}
	// No key on the bucket: no warning.
	_, diags, _ = runLogSourceModifyPlan(t, map[string][]fakeResponse{lsCheckKey: {
		trpcOK(`{"region":"eu-west-1","aws_account_id":"123456789012"}`),
	}}, plan, nil)
	requireNoDiags(t, diags)
}

// find_kms_key known only at apply. Known account: the key is unknown at plan, so a key found when the
// flag turns out on does not break the plan made again at apply. Unknown account (the log-source module
// with wait_for on Terraform before 1.6): null, so the module's KMS grant for_each stays known.
func TestLogSourceModifyPlanFindKmsKeyUnknown(t *testing.T) {
	for name, tc := range map[string]struct {
		account     types.String
		wantUnknown bool
	}{"known account": {types.StringValue(lsStreamAccount), true}, "unknown account": {types.StringUnknown(), false}} {
		t.Run(name, func(t *testing.T) {
			plan := lsPlan("bucket")
			plan.FindKmsKey = types.BoolUnknown()
			plan.AccountID = tc.account
			got, _, _ := runLogSourceModifyPlan(t, map[string][]fakeResponse{lsCheckKey: {
				trpcOK(`{"region":"eu-west-1","aws_account_id":"123456789012","kms_key_arn":"` + lsKey + `","kms_from":"bucket"}`),
			}}, plan, nil)
			if got.KmsKeyArn.IsUnknown() != tc.wantUnknown || (!tc.wantUnknown && !got.KmsKeyArn.IsNull()) {
				t.Errorf("kms_key_arn = %v, want unknown = %v", got.KmsKeyArn, tc.wantUnknown)
			}
		})
	}
}

// An update of read, folders or eks_account regions also changes the stack parameters that carry them.
func TestLogSourceModifyPlanStackInputs(t *testing.T) {
	params := func(kv ...string) types.Map {
		m := map[string]attr.Value{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = types.StringValue(kv[i+1])
		}
		return types.MapValueMust(types.StringType, m)
	}
	t.Run("bucket read and folders", func(t *testing.T) {
		prior := lsState("bucket")
		prior.Parameters = params("SourceId", lsSourceID, "Read", "all", "Folders", "")
		plan := prior
		plan.Read = types.StringValue("skip")
		plan.Folders = strList("tmp/", "old/")
		got, diags, _ := runLogSourceModifyPlan(t, nil, plan, &prior)
		requireNoDiags(t, diags)
		if !got.Parameters.Equal(params("SourceId", lsSourceID, "Read", "skip", "Folders", "tmp/,old/")) {
			t.Errorf("parameters = %v", got.Parameters)
		}
	})
	t.Run("eks_account regions", func(t *testing.T) {
		prior := lsState("eks_account")
		prior.Parameters = params("SourceId", lsSourceID, "Regions", "us-east-1")
		plan := prior
		plan.Regions = strList("us-east-1", "eu-west-1")
		got, diags, _ := runLogSourceModifyPlan(t, nil, plan, &prior)
		requireNoDiags(t, diags)
		if !got.Parameters.Equal(params("SourceId", lsSourceID, "Regions", "us-east-1,eu-west-1")) {
			t.Errorf("parameters = %v", got.Parameters)
		}
	})
	t.Run("a key the link did not give is not added", func(t *testing.T) {
		prior := lsState("bucket")
		plan := prior
		plan.Read = types.StringValue("skip")
		plan.Folders = strList("tmp/")
		got, diags, _ := runLogSourceModifyPlan(t, nil, plan, &prior)
		requireNoDiags(t, diags)
		if !got.Parameters.Equal(prior.Parameters) {
			t.Errorf("parameters = %v, want unchanged %v", got.Parameters, prior.Parameters)
		}
	})
}

// If the cleanup fails too, the ID stays in state so the next apply removes the source.
func TestLogSourceCreateFailedCleanupKeepsTheID(t *testing.T) {
	_, c := newOrgFake(t, map[string][]fakeResponse{
		lsCreateKey: {lsCreated(`[]`)},
		lsRemoveKey: {trpcFail(500, "boom")},
	})
	r := NewAWSLogSourceResource()
	s := configured(t, r, c)
	state, diags := doCreate(t, r, s, lsPlan("bucket"))
	requireError(t, diags, "no stack link", "next apply")
	var got AWSLogSourceResourceModel
	getState(t, state, &got)
	if got.ID.ValueString() != lsSourceID || !got.Parameters.IsNull() {
		t.Errorf("state = id %s, parameters %v", got.ID, got.Parameters)
	}
}

// An input known only at apply makes the parameters unknown, so the plan made again at apply can fill them.
func TestLogSourceModifyPlanUnknownInputMakesParametersUnknown(t *testing.T) {
	prior := lsState("bucket")
	plan := prior
	plan.Folders = types.ListValueMust(types.StringType, []attr.Value{types.StringUnknown()})
	plan.Read = types.StringValue("only")
	got, diags, _ := runLogSourceModifyPlan(t, nil, plan, &prior)
	requireNoDiags(t, diags)
	if !got.Parameters.IsUnknown() {
		t.Errorf("parameters = %v, want unknown", got.Parameters)
	}
}

// A short failure of the bucket check is tried again, so the plan made again at apply finds the same key.
func TestLogSourceModifyPlanRetriesTheBucketCheck(t *testing.T) {
	found := trpcOK(`{"region":"eu-west-1","aws_account_id":"123456789012","kms_key_arn":"` + lsKey + `","kms_from":"bucket"}`)
	for name, first := range map[string]fakeResponse{
		"5xx":             trpcFail(502, "bad gateway"),
		"bucket not read": trpcOK(`{"aws_account_id":"123456789012"}`),
	} {
		t.Run(name, func(t *testing.T) {
			got, diags, f := runLogSourceModifyPlan(t, map[string][]fakeResponse{lsCheckKey: {first, found}}, lsPlan("bucket"), nil)
			requireNoDiags(t, diags)
			if got.KmsKeyArn.ValueString() != lsKey || len(f.procedures()) != 2 {
				t.Errorf("kms_key_arn = %v, calls = %v", got.KmsKeyArn, f.procedures())
			}
		})
	}
	// A 4xx is not tried again.
	_, _, f := runLogSourceModifyPlan(t, map[string][]fakeResponse{lsCheckKey: {trpcFail(400, "bad"), found}}, lsPlan("bucket"), nil)
	if len(f.procedures()) != 1 {
		t.Errorf("calls = %v", f.procedures())
	}
}

// The stack takes the folders joined by commas, so a folder with a comma is refused.
func TestLogSourceFoldersNoComma(t *testing.T) {
	r := NewAWSLogSourceResource()
	var sr resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &sr)
	folders := sr.Schema.Attributes["folders"].(schema.ListAttribute)
	for in, wantErr := range map[string]bool{"audit,archive/": true, "audit/": false} {
		req := validator.ListRequest{Path: path.Root("folders"),
			ConfigValue: types.ListValueMust(types.StringType, []attr.Value{types.StringValue(in)})}
		var resp validator.ListResponse
		for _, v := range folders.Validators {
			v.ValidateList(context.Background(), req, &resp)
		}
		if resp.Diagnostics.HasError() != wantErr {
			t.Errorf("%q: error = %v, want %v", in, resp.Diagnostics.HasError(), wantErr)
		}
	}
}
