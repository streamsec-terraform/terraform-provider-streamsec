package provider

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"terraform-provider-streamsec/internal/client"
)

// orgFake answers tRPC calls by "METHOD procedure" (the query string is ignored) from a
// sequence of responses; the last one repeats. It records every call; a GET's Body is its decoded input query value.
type orgFake struct {
	t     *testing.T
	mu    sync.Mutex
	seq   map[string][]fakeResponse
	calls []apiCall
}

func newOrgFake(t *testing.T, seq map[string][]fakeResponse) (*orgFake, *client.Client) {
	t.Helper()
	f := &orgFake{t: t, seq: seq}
	srv := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	oldPoll, oldUnit := orgPollInterval, orgTimeoutUnit
	orgPollInterval, orgTimeoutUnit = time.Millisecond, time.Millisecond
	t.Cleanup(func() { orgPollInterval, orgTimeoutUnit = oldPoll, oldUnit })
	return f, &client.Client{
		Host:       srv.Listener.Addr().String(),
		Token:      testToken,
		Workspace:  testWorkspace,
		HTTPClient: srv.Client(),
	}
}

func (f *orgFake) serve(w http.ResponseWriter, r *http.Request) {
	call := apiCall{Method: r.Method, URI: r.URL.Path}
	raw, _ := io.ReadAll(r.Body)
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &call.Body); err != nil {
			f.t.Errorf("request body is not a JSON object: %s", err)
		}
	}
	if input := r.URL.Query().Get("input"); r.Method == http.MethodGet && input != "" {
		if err := json.Unmarshal([]byte(input), &call.Body); err != nil {
			f.t.Errorf("input is not a JSON object: %s", err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	key := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/trpc/"+orgProcedurePrefix)
	responses := f.seq[key]
	if len(responses) == 0 {
		f.t.Errorf("unexpected call %s", key)
		w.WriteHeader(http.StatusTeapot)
		return
	}
	resp := responses[0]
	if len(responses) > 1 {
		f.seq[key] = responses[1:]
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.status)
	_, _ = w.Write([]byte(resp.body))
}

// procedures lists the calls made, as "METHOD procedure".
func (f *orgFake) procedures() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		out = append(out, c.Method+" "+strings.TrimPrefix(c.URI, "/trpc/"+orgProcedurePrefix))
	}
	return out
}

// bodyOf returns the body (for a GET, the input) of the n-th call to the procedure.
func (f *orgFake) bodyOf(procedure string, n int) map[string]interface{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	seen := 0
	for _, c := range f.calls {
		if strings.HasSuffix(c.URI, "."+procedure) || strings.HasSuffix(c.URI, "/"+procedure) {
			if seen == n {
				return c.Body
			}
			seen++
		}
	}
	f.t.Fatalf("no call %d to %s", n, procedure)
	return nil
}

func trpcOK(data string) fakeResponse { return fakeResponse{200, `{"result":{"data":` + data + `}}`} }

func trpcFail(status int, message string) fakeResponse {
	return fakeResponse{status, `{"error":{"message":"` + message + `","data":{"httpStatus":` + itoa(status) + `}}}`}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
