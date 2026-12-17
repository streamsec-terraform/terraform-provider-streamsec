package client

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

const trpcProc = "integrations.aws_organizations."

func TestTRPCQuerySendsGetWithEncodedInput(t *testing.T) {
	srv, captured := newRESTTestServer(t, 200, `{"result":{"data":{"_id":"o1"}}}`)
	defer srv.Close()
	c := restTestClient(srv, "tok", "ws")

	var out struct {
		ID string `json:"_id"`
	}
	if err := c.TRPCQuery(context.Background(), trpcProc+"get", map[string]string{"id": "o1"}, &out); err != nil {
		t.Fatalf("TRPCQuery: %s", err)
	}
	if out.ID != "o1" {
		t.Errorf("out.ID = %q, want o1", out.ID)
	}
	req := captured.get(t, 0)
	if req.method != http.MethodGet {
		t.Errorf("method = %s, want GET", req.method)
	}
	if want := "/trpc/integrations.aws_organizations.get?input=%7B%22id%22%3A%22o1%22%7D"; req.uri != want {
		t.Errorf("uri = %s, want %s", req.uri, want)
	}
	if got := req.headers.Get("Authorization"); got != "Bearer tok" {
		t.Errorf("Authorization = %q", got)
	}
	if got := req.headers.Get("customer"); got != "ws" {
		t.Errorf("customer = %q", got)
	}
}

func TestTRPCMutationPostsJSONBody(t *testing.T) {
	srv, captured := newRESTTestServer(t, 200, `{"result":{"data":{"ok":true}}}`)
	defer srv.Close()
	c := restTestClient(srv, "tok", "ws")

	var out struct {
		OK bool `json:"ok"`
	}
	if err := c.TRPCMutation(context.Background(), trpcProc+"verify", map[string]string{"id": "o1"}, &out); err != nil {
		t.Fatalf("TRPCMutation: %s", err)
	}
	if !out.OK {
		t.Errorf("out.OK = false")
	}
	req := captured.get(t, 0)
	if req.method != http.MethodPost {
		t.Errorf("method = %s, want POST", req.method)
	}
	if want := "/trpc/integrations.aws_organizations.verify"; req.uri != want {
		t.Errorf("uri = %s, want %s", req.uri, want)
	}
	if string(req.body) != `{"id":"o1"}` {
		t.Errorf("body = %s", req.body)
	}
	if got := req.headers.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
}

func TestTRPCErrorIsAPIErrorWithReason(t *testing.T) {
	srv, _ := newRESTTestServer(t, 400, `{"error":{"message":"Choose at least one folder","data":{"httpStatus":400,"reason":"folder_missing"}}}`)
	defer srv.Close()
	c := restTestClient(srv, "tok", "ws")

	err := c.TRPCMutation(context.Background(), trpcProc+"create", map[string]string{}, nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want *APIError", err)
	}
	if apiErr.StatusCode != 400 {
		t.Errorf("StatusCode = %d, want 400", apiErr.StatusCode)
	}
	if want := "Choose at least one folder (folder_missing)"; apiErr.Detail != want {
		t.Errorf("Detail = %q, want %q", apiErr.Detail, want)
	}
}

func TestTRPCUndecodableSuccessIsAnError(t *testing.T) {
	srv, _ := newRESTTestServer(t, 200, `not json`)
	defer srv.Close()
	c := restTestClient(srv, "tok", "ws")

	var out map[string]interface{}
	if err := c.TRPCQuery(context.Background(), trpcProc+"get", map[string]string{"id": "o1"}, &out); err == nil {
		t.Fatal("want an error")
	}
}
