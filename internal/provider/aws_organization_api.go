package provider

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"terraform-provider-streamsec/internal/client"
	"time"
)

var orgPollInterval = 15 * time.Second
var orgTimeoutUnit = time.Minute

// roleSettling is how long, in orgTimeoutUnit, a new IAM role may refuse AssumeRole.
const roleSettling = 15

const orgProcedurePrefix = "integrations.aws_organizations."

type orgPendingChange struct {
	OUIDs                   []string `json:"ou_ids"`
	RealtimeRegions         []string `json:"realtime_regions"`
	CollectorSkipAccountIDs []string `json:"collector_skip_account_ids"`
	RetryToken              string   `json:"retry_token"`
	SavedBy                 string   `json:"saved_by"`
}

type orgAccessCheck struct {
	Code  string `json:"code"`
	State string `json:"state"`
}

type orgTemplateUpdate struct {
	Stack   string `json:"stack"`
	Command string `json:"command"`
}

type orgRecord struct {
	ID     string `json:"_id"`
	Status string `json:"status"`

	RoleName  string `json:"role_name"`
	StackLink string `json:"stack_link"`
	RootID    string `json:"root_id"`
	Access    struct {
		OUIDs []string `json:"ou_ids"`
	} `json:"access"`
	RealtimeRegions         []string            `json:"realtime_regions"`
	CollectorSkipAccountIDs []string            `json:"collector_skip_account_ids"`
	PendingChange           *orgPendingChange   `json:"pending_change"`
	Syncing                 bool                `json:"syncing"`
	InstallDoneAt           string              `json:"install_done_at"`
	InstallStackStatus      string              `json:"install_stack_status"`
	AccessChecks            []orgAccessCheck    `json:"access_checks"`
	MemberCount             int64               `json:"member_count"`
	ScannedAccountCount     int64               `json:"scanned_account_count"`
	TemplateUpdates         []orgTemplateUpdate `json:"template_updates"`
	RemovingSince           string              `json:"removing_since"`
	RegionsToSkip           *[]string           `json:"regions_to_skip"` // nil when the answer does not have it
	AutoOnboard             *bool               `json:"auto_onboard"`
}

type orgAccount struct {
	AWSAccountID     string `json:"aws_account_id"`
	InAccess         bool   `json:"in_access"`
	Selected         *bool  `json:"selected"`
	AlreadyConnected bool   `json:"already_connected"`
	LeftAt           string `json:"left_at"`
}

type orgAccountsPage struct {
	Results []orgAccount `json:"results"`
	Total   int          `json:"total"`
	Current int          `json:"current"`
}

type orgAPI struct{ c *client.Client }

// orgList sends a nil or empty list as [], never null.
func orgList(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

type orgIDInput struct {
	ID string `json:"id"`
}

func (a orgAPI) mutate(ctx context.Context, procedure string, input interface{}) (orgRecord, error) {
	var rec orgRecord
	err := a.c.TRPCMutation(ctx, orgProcedurePrefix+procedure, input, &rec)
	return rec, err
}

func (a orgAPI) create(ctx context.Context, displayName, managementAccountID, stackRegion string, managementCollector bool, regionsToSkip []string) (orgRecord, error) {
	return a.mutate(ctx, "create", map[string]interface{}{
		"display_name":          displayName,
		"management_account_id": managementAccountID,
		"stack_region":          stackRegion,
		"management_collector":  managementCollector,
		"regions_to_skip":       orgList(regionsToSkip),
	})
}

func (a orgAPI) get(ctx context.Context, id string) (orgRecord, error) {
	var rec orgRecord
	err := a.c.TRPCQuery(ctx, orgProcedurePrefix+"get", orgIDInput{id}, &rec)
	return rec, err
}

func (a orgAPI) list(ctx context.Context) ([]orgRecord, error) {
	var recs []orgRecord
	err := a.c.TRPCQuery(ctx, orgProcedurePrefix+"list", nil, &recs)
	return recs, err
}

func (a orgAPI) verify(ctx context.Context, id string) (orgRecord, error) {
	return a.mutate(ctx, "verify", orgIDInput{id})
}

func (a orgAPI) saveFolders(ctx context.Context, id string, ouIDs []string) (orgRecord, error) {
	return a.mutate(ctx, "saveFolders", map[string]interface{}{"id": id, "ou_ids": orgList(ouIDs)})
}

func (a orgAPI) saveRegionsToSkip(ctx context.Context, id string, regions []string) (orgRecord, error) {
	return a.mutate(ctx, "saveRegionsToSkip", map[string]interface{}{"id": id, "regions_to_skip": orgList(regions)})
}

func (a orgAPI) saveRealtimeRegions(ctx context.Context, id string, regions []string) (orgRecord, error) {
	return a.mutate(ctx, "saveRealtimeRegions", map[string]interface{}{"id": id, "regions": orgList(regions)})
}

func (a orgAPI) saveSelection(ctx context.Context, id string, ticked, unticked []string, autoOnboard, selectAll bool) (orgRecord, error) {
	return a.mutate(ctx, "saveSelection", map[string]interface{}{
		"id":                   id,
		"ticked_account_ids":   orgList(ticked),
		"unticked_account_ids": orgList(unticked),
		"auto_onboard":         autoOnboard,
		"select_all":           selectAll,
	})
}

func (a orgAPI) accounts(ctx context.Context, id string, skip, limit int) (orgAccountsPage, error) {
	var page orgAccountsPage
	err := a.c.TRPCQuery(ctx, orgProcedurePrefix+"accounts", map[string]interface{}{"id": id, "skip": skip, "limit": limit}, &page)
	return page, err
}

// sync returns false when a sync is already running.
func (a orgAPI) sync(ctx context.Context, id string) (bool, error) {
	var out struct {
		Started bool `json:"started"`
	}
	err := a.c.TRPCMutation(ctx, orgProcedurePrefix+"sync", orgIDInput{id}, &out)
	return out.Started, err
}

func (a orgAPI) delete(ctx context.Context, id string, removeAccounts bool) error {
	return a.c.TRPCMutation(ctx, orgProcedurePrefix+"delete", map[string]interface{}{"id": id, "remove_accounts": removeAccounts}, nil)
}

// stackValues are the CloudFormation parameters in an organization's stack link.
type stackValues struct {
	ExternalID           string
	StreamAccountID      string
	Suffix               string
	CollectionToken      string
	StreamAPIURL         string
	ArtifactBucketPrefix string
	CFTBucketName        string
}

// parseStackLink reads the param_* keys after "quickcreate?" in the link's fragment.
func parseStackLink(link string) (stackValues, error) {
	u, err := url.Parse(link)
	if err != nil {
		// url.Error and the query errors can echo the link, which holds the collection token.
		return stackValues{}, errors.New("the stack link is not a valid URL")
	}
	_, query, ok := strings.Cut(u.EscapedFragment(), "quickcreate?")
	if !ok {
		return stackValues{}, fmt.Errorf("the stack link has no quickcreate parameters")
	}
	params, err := url.ParseQuery(query)
	if err != nil {
		return stackValues{}, errors.New("the stack link parameters are not valid")
	}
	var missing []string
	get := func(key string) string {
		v := params.Get("param_" + key)
		if v == "" {
			missing = append(missing, "param_"+key)
		}
		return v
	}
	values := stackValues{
		ExternalID:           get("ExternalId"),
		StreamAccountID:      get("StreamAccountId"),
		Suffix:               get("Suffix"),
		CollectionToken:      get("CollectionToken"),
		StreamAPIURL:         get("StreamApiUrl"),
		ArtifactBucketPrefix: get("ArtifactBucketPrefix"),
		CFTBucketName:        get("CFTBucketName"),
	}
	if len(missing) > 0 {
		return stackValues{}, fmt.Errorf("the stack link has no %s", strings.Join(missing, ", "))
	}
	return values, nil
}

// streamRetry counts Stream errors in a row during a wait.
type streamRetry struct{ failures int }

// check returns retry=true for a network error or 5xx that is not the streamRetryLimit-th in a row.
// It returns err for a 4xx or the last allowed failure; a nil err resets the count.
func (s *streamRetry) check(err error) (retry bool, out error) {
	if err == nil {
		s.failures = 0
		return false, nil
	}
	var apiErr *client.APIError
	if s.failures++; s.failures < streamRetryLimit && (!errors.As(err, &apiErr) || apiErr.StatusCode >= 500) {
		return true, nil
	}
	return false, err
}

// streamRetryLimit is how many transient Stream errors in a row end a wait.
const streamRetryLimit = 3

// waitFor runs check at once and then every interval until it returns true, fails or the timeout passes.
func waitFor(ctx context.Context, timeout, interval time.Duration, check func() (bool, error)) error {
	deadline := time.Now().Add(timeout)
	for {
		done, err := check()
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("timed out after %s", timeout)
		}
		wait := interval
		if left := time.Until(deadline); left < wait {
			wait = left // the last check at the deadline, not an interval after it
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}
