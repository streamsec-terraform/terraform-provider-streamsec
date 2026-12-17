package provider

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"terraform-provider-streamsec/internal/client"
)

const logSourceProcedurePrefix = "integrations.log_sources."

type logSourceStackRef struct {
	Name         string `json:"name"`
	AwsAccountID string `json:"aws_account_id"`
	Region       string `json:"region"`
}

type logSourceRecord struct {
	ID        string             `json:"id"`
	Kind      string             `json:"kind"`
	KmsKeyArn *string            `json:"kms_key_arn"`
	Stack     *logSourceStackRef `json:"stack"`
}

type logSourceLink struct {
	Kind         string `json:"kind"`
	StackName    string `json:"stack_name"`
	AwsAccountID string `json:"aws_account_id"`
	Region       string `json:"region"`
	URL          string `json:"url"` // holds the collection token
}

type logSourceCreateAnswer struct {
	Source logSourceRecord `json:"source"`
	Links  []logSourceLink `json:"links"`
}

type logSourceBucketFacts struct {
	Region         *string `json:"region"`
	AwsAccountID   string  `json:"aws_account_id"`
	Listed         bool    `json:"listed"`
	ListedSourceID string  `json:"listed_source_id"`
	Elsewhere      *struct {
		AccountID    string `json:"account_id"`
		AwsAccountID string `json:"aws_account_id"`
		Name         string `json:"name"`
	} `json:"elsewhere"`
	RoleFailed        bool    `json:"role_failed"`
	UnsupportedRegion bool    `json:"unsupported_region"`
	KmsKeyArn         *string `json:"kms_key_arn"`
	KmsFrom           string  `json:"kms_from"`
	ControlTower      *struct {
		TopicArn string `json:"topic_arn"`
	} `json:"control_tower"`
	EarlierReader *struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"earlier_reader"`
}

type logSourceStackAnswer struct {
	State string `json:"state"`
	Stack *struct {
		StackState string  `json:"stack_state"`
		Status     string  `json:"status"`
		Failure    *string `json:"failure"`
		Latest     *struct {
			Version     string `json:"version"`
			TemplateURL string `json:"template_url"`
		} `json:"latest"`
		Instances []struct {
			Region string  `json:"region"`
			State  string  `json:"state"`
			Reason *string `json:"reason"`
		} `json:"instances"`
	} `json:"stack"`
}

type logSourceAPI struct{ c *client.Client }

func (a logSourceAPI) create(ctx context.Context, body map[string]interface{}) (logSourceCreateAnswer, error) {
	var out logSourceCreateAnswer
	err := a.c.TRPCMutation(ctx, logSourceProcedurePrefix+"create", body, &out)
	return out, err
}

func (a logSourceAPI) list(ctx context.Context) ([]logSourceRecord, error) {
	var out []logSourceRecord
	err := a.c.TRPCQuery(ctx, logSourceProcedurePrefix+"list", nil, &out)
	return out, err
}

func (a logSourceAPI) remove(ctx context.Context, id string) error {
	return a.c.TRPCMutation(ctx, logSourceProcedurePrefix+"remove", map[string]interface{}{"id": id}, nil)
}

func (a logSourceAPI) checkBucket(ctx context.Context, accountID, bucket string, eks bool) (logSourceBucketFacts, error) {
	var out logSourceBucketFacts
	err := a.c.TRPCMutation(ctx, logSourceProcedurePrefix+"checkBucket", map[string]interface{}{
		"account_id": accountID,
		"bucket":     bucket,
		"eks":        eks,
	}, &out)
	return out, err
}

func (a logSourceAPI) readStack(ctx context.Context, id string) (logSourceStackAnswer, error) {
	var out logSourceStackAnswer
	err := a.c.TRPCQuery(ctx, logSourceProcedurePrefix+"readStack", map[string]interface{}{"id": id, "deep": false}, &out)
	return out, err
}

// logSourceStackValues are the values in a log source's quick-create link.
type logSourceStackValues struct {
	TemplateURL string
	StackName   string
	Region      string
	Parameters  map[string]string // param_* keys, prefix removed
}

// parseLogSourceLink reads the region query and the fragment after "quickcreate?".
// Its errors never echo the link, which holds the collection token.
func parseLogSourceLink(link string) (logSourceStackValues, error) {
	u, err := url.Parse(link)
	if err != nil {
		return logSourceStackValues{}, errors.New("the stack link is not a valid URL")
	}
	_, query, ok := strings.Cut(u.EscapedFragment(), "quickcreate?")
	if !ok {
		return logSourceStackValues{}, errors.New("the stack link has no quickcreate parameters")
	}
	params, err := url.ParseQuery(query)
	if err != nil {
		return logSourceStackValues{}, errors.New("the stack link parameters are not valid")
	}
	values := logSourceStackValues{
		Region:      u.Query().Get("region"),
		TemplateURL: params.Get("templateURL"),
		StackName:   params.Get("stackName"),
		Parameters:  map[string]string{},
	}
	for key, vals := range params {
		if name, ok := strings.CutPrefix(key, "param_"); ok && len(vals) > 0 {
			values.Parameters[name] = vals[0]
		}
	}
	var missing []string
	if values.Region == "" {
		missing = append(missing, "region")
	}
	if values.TemplateURL == "" {
		missing = append(missing, "templateURL")
	}
	if values.StackName == "" {
		missing = append(missing, "stackName")
	}
	if values.Parameters["CollectionToken"] == "" {
		missing = append(missing, "param_CollectionToken")
	}
	if len(missing) > 0 {
		return logSourceStackValues{}, fmt.Errorf("the stack link has no %s", strings.Join(missing, ", "))
	}
	return values, nil
}
