package provider

import (
	"context"
	"strings"
	"testing"
)

const testLogSourceLink = "https://console.aws.amazon.com/cloudformation/home?region=eu-west-1#/stacks/quickcreate?templateURL=https%3A%2F%2Fb.s3.amazonaws.com%2Flog-stack.yaml&stackName=StreamSecurity-Logs-abc123def456&param_BucketName=logs&param_Folders=a%2F%2Cb%2F&param_CollectionToken=tok&param_SourceId=0123456789abcdef01234567"

func TestParseLogSourceLink(t *testing.T) {
	v, err := parseLogSourceLink(testLogSourceLink)
	if err != nil {
		t.Fatal(err)
	}
	if v.Region != "eu-west-1" || v.StackName != "StreamSecurity-Logs-abc123def456" || v.TemplateURL != "https://b.s3.amazonaws.com/log-stack.yaml" {
		t.Errorf("unexpected values: %+v", v)
	}
	if v.Parameters["Folders"] != "a/,b/" || v.Parameters["CollectionToken"] != "tok" || v.Parameters["BucketName"] != "logs" {
		t.Errorf("unexpected parameters: %v", v.Parameters)
	}
	for k := range v.Parameters {
		if strings.HasPrefix(k, "param_") {
			t.Errorf("key %q keeps its prefix", k)
		}
	}
}

func TestParseLogSourceLinkErrorsHideToken(t *testing.T) {
	links := map[string]string{
		"no stackName":  strings.Replace(testLogSourceLink, "&stackName=StreamSecurity-Logs-abc123def456", "", 1),
		"no template":   strings.Replace(testLogSourceLink, "templateURL=https%3A%2F%2Fb.s3.amazonaws.com%2Flog-stack.yaml&", "", 1),
		"no token":      strings.Replace(testLogSourceLink, "&param_CollectionToken=tok", "", 1),
		"malformed URL": "https://console.aws.amazon.com/%zz?param_CollectionToken=tok",
		"bad query":     "https://console.aws.amazon.com/home#/stacks/quickcreate?param_CollectionToken=tok;x=%zz",
		"no fragment":   "https://console.aws.amazon.com/home?param_CollectionToken=tok",
	}
	for name, link := range links {
		_, err := parseLogSourceLink(link)
		if err == nil {
			t.Errorf("%s: want an error", name)
			continue
		}
		if strings.Contains(err.Error(), "tok") {
			t.Errorf("%s: error shows the token: %v", name, err)
		}
	}
	_, err := parseLogSourceLink(strings.Replace(testLogSourceLink, "&stackName=StreamSecurity-Logs-abc123def456", "", 1))
	if err == nil || !strings.Contains(err.Error(), "stackName") {
		t.Errorf("error should name stackName: %v", err)
	}
	_, err = parseLogSourceLink(strings.Replace(testLogSourceLink, "?region=eu-west-1", "", 1))
	if err == nil || !strings.Contains(err.Error(), "region") || strings.Contains(err.Error(), "tok") {
		t.Errorf("error should name region without the token: %v", err)
	}
}

func TestLogSourceAPICalls(t *testing.T) {
	f, c := newOrgFake(t, map[string][]fakeResponse{
		"POST /trpc/integrations.log_sources.create":      {trpcOK(`{"source":{"id":"s1","kind":"bucket","kms_key_arn":null,"stack":{"name":"n","aws_account_id":"123456789012","region":"eu-west-1"}},"links":[{"kind":"log_stack","stack_name":"n","aws_account_id":"123456789012","region":"eu-west-1","url":"https://x"}]}`)},
		"GET /trpc/integrations.log_sources.list":         {trpcOK(`[{"id":"s1","kind":"bucket","kms_key_arn":"arn:k","stack":null}]`)},
		"POST /trpc/integrations.log_sources.remove":      {trpcOK(`{"id":"s1","removed":true,"stack":null}`)},
		"POST /trpc/integrations.log_sources.checkBucket": {trpcOK(`{"region":"eu-west-1","listed":true,"listed_source_id":"s9","kms_key_arn":"arn:kms","kms_from":"bucket","control_tower":{"topic_arn":"arn:sns"},"earlier_reader":{"kind":"log_stack","name":"x"}}`)},
		"GET /trpc/integrations.log_sources.readStack":    {trpcOK(`{"state":"found","stack":{"stack_state":"installed","status":"CREATE_COMPLETE","failure":null,"latest":{"version":"3","template_url":"https://t/l.yaml"},"instances":[{"region":"us-east-1","state":"failed","reason":"r"}]}}`)},
	})
	api := logSourceAPI{c}
	ctx := context.Background()

	created, err := api.create(ctx, map[string]interface{}{"kind": "bucket"})
	if err != nil {
		t.Fatal(err)
	}
	if created.Source.ID != "s1" || created.Source.Stack == nil || created.Source.Stack.Region != "eu-west-1" || len(created.Links) != 1 || created.Links[0].URL != "https://x" {
		t.Errorf("create answer: %+v", created)
	}
	if got := f.bodyOf("create", 0); got["kind"] != "bucket" {
		t.Errorf("create body: %v", got)
	}

	recs, err := api.list(ctx)
	if err != nil || len(recs) != 1 || recs[0].KmsKeyArn == nil || *recs[0].KmsKeyArn != "arn:k" || recs[0].Stack != nil {
		t.Errorf("list: %+v %v", recs, err)
	}

	if err := api.remove(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if got := f.bodyOf("remove", 0); len(got) != 1 || got["id"] != "s1" {
		t.Errorf("remove body: %v", got)
	}

	facts, err := api.checkBucket(ctx, "acc1", "logs", true)
	if err != nil {
		t.Fatal(err)
	}
	if !facts.Listed || facts.ListedSourceID != "s9" || facts.KmsKeyArn == nil || *facts.KmsKeyArn != "arn:kms" || facts.KmsFrom != "bucket" ||
		facts.ControlTower == nil || facts.ControlTower.TopicArn != "arn:sns" || facts.EarlierReader == nil || facts.EarlierReader.Name != "x" ||
		facts.Region == nil || *facts.Region != "eu-west-1" {
		t.Errorf("facts: %+v", facts)
	}
	if got := f.bodyOf("checkBucket", 0); got["account_id"] != "acc1" || got["bucket"] != "logs" || got["eks"] != true || len(got) != 3 {
		t.Errorf("checkBucket body: %v", got)
	}

	stack, err := api.readStack(ctx, "s1")
	if err != nil {
		t.Fatal(err)
	}
	if stack.State != "found" || stack.Stack == nil || stack.Stack.StackState != "installed" || stack.Stack.Latest == nil ||
		stack.Stack.Latest.TemplateURL != "https://t/l.yaml" || len(stack.Stack.Instances) != 1 || stack.Stack.Instances[0].Reason == nil {
		t.Errorf("stack: %+v", stack)
	}

	want := []string{"POST /trpc/integrations.log_sources.create", "GET /trpc/integrations.log_sources.list", "POST /trpc/integrations.log_sources.remove", "POST /trpc/integrations.log_sources.checkBucket", "GET /trpc/integrations.log_sources.readStack"}
	got := f.procedures()
	for i := range want {
		if i >= len(got) || got[i] != want[i] {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	}
}
