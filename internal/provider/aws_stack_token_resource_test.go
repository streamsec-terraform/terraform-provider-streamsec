package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const stTok = "real-token-value"

func stModel(value types.String, triggers types.Map, parameter types.String) AWSStackTokenResourceModel {
	return AWSStackTokenResourceModel{ID: types.StringValue("stack-token"), Value: value, Triggers: triggers, Parameter: parameter}
}

func stTriggers(read string) types.Map {
	return types.MapValueMust(types.StringType, map[string]attr.Value{"Read": types.StringValue(read), "template_url": types.StringValue("https://t")})
}

// runStackTokenPlan plans config `cfg` against `prior` (nil = create) as Terraform would.
func runStackTokenPlan(t *testing.T, cfg AWSStackTokenResourceModel, prior *AWSStackTokenResourceModel) types.String {
	t.Helper()
	r := NewAWSStackTokenResource()
	s := configured(t, r, nil)
	config := cfg
	config.ID = types.StringNull()
	config.Parameter = types.StringNull()
	planned := cfg
	planned.Parameter = types.StringUnknown()
	req := resource.ModifyPlanRequest{Config: configOf(t, s, config), Plan: planOf(t, s, planned), State: nullState(s)}
	if prior != nil {
		planned.ID = prior.ID
		if cfg.Value.Equal(prior.Value) && cfg.Triggers.Equal(prior.Triggers) {
			planned.Parameter = prior.Parameter // no config change: the framework keeps computed values
		}
		req.Plan = planOf(t, s, planned)
		req.State = stateOf(t, s, *prior)
	} else {
		planned.ID = types.StringUnknown()
		req.Plan = planOf(t, s, planned)
	}
	resp := &resource.ModifyPlanResponse{Plan: req.Plan}
	r.(resource.ResourceWithModifyPlan).ModifyPlan(context.Background(), req, resp)
	requireNoDiags(t, resp.Diagnostics)
	var got AWSStackTokenResourceModel
	requireNoDiags(t, resp.Plan.Get(context.Background(), &got))
	return got.Parameter
}

func TestStackTokenCreateAndReadMasks(t *testing.T) {
	r := NewAWSStackTokenResource()
	s := configured(t, r, nil)
	plan := stModel(types.StringValue(stTok), stTriggers("all"), types.StringValue(stTok))
	plan.ID = types.StringUnknown()
	state, diags := doCreate(t, r, s, plan)
	requireNoDiags(t, diags)
	var got AWSStackTokenResourceModel
	getState(t, state, &got)
	if got.Parameter.ValueString() != stTok || got.ID.ValueString() != "stack-token" {
		t.Fatalf("created = %+v", got)
	}

	state, diags = doRead(t, r, s, got)
	requireNoDiags(t, diags)
	getState(t, state, &got)
	if got.Parameter.ValueString() != stackTokenMasked || got.Value.ValueString() != stTok {
		t.Errorf("read = parameter %q, value kept %v", got.Parameter.ValueString(), got.Value.ValueString() == stTok)
	}
}

func TestStackTokenPlan(t *testing.T) {
	refreshed := stModel(types.StringValue(stTok), stTriggers("all"), types.StringValue(stackTokenMasked))
	cases := []struct {
		name  string
		cfg   AWSStackTokenResourceModel
		prior *AWSStackTokenResourceModel
		want  types.String
	}{
		{"create gives the token", stModel(types.StringValue(stTok), stTriggers("all"), types.StringNull()), nil, types.StringValue(stTok)},
		{"create with unknown token stays unknown", stModel(types.StringUnknown(), stTriggers("all"), types.StringNull()), nil, types.StringUnknown()},
		{"no change keeps **** (no stack diff)", stModel(types.StringValue(stTok), stTriggers("all"), types.StringNull()), &refreshed, types.StringValue(stackTokenMasked)},
		{"trigger change gives the token", stModel(types.StringValue(stTok), stTriggers("skip"), types.StringNull()), &refreshed, types.StringValue(stTok)},
		{"token change gives the new token", stModel(types.StringValue("new"), stTriggers("all"), types.StringNull()), &refreshed, types.StringValue("new")},
		{"unknown trigger gives the token", stModel(types.StringValue(stTok), types.MapUnknown(types.StringType), types.StringNull()), &refreshed, types.StringValue(stTok)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := runStackTokenPlan(t, tc.cfg, tc.prior); !got.Equal(tc.want) {
				t.Errorf("parameter = %v, want %v", got, tc.want)
			}
		})
	}
}
