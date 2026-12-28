package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-log/tflog"
)

const (
	// The most of an error body read, and the longest reason kept from it in an APIError's Detail.
	maxErrorBody   = 64 << 10
	maxErrorDetail = 512
	// The most of an answer left after decoding that is read so its connection is reused;
	// a longer one's connection is closed.
	maxDrainedBody = 64 << 10
)

var defaultHTTPClient = &http.Client{Timeout: 60 * time.Second}

// APIError is a non-2xx answer from the Stream Security REST API.
type APIError struct {
	Method     string
	Path       string
	StatusCode int
	// Detail is the reason given: the body's "detail" field, else its "error" field, else the body itself.
	Detail string
	ID     string
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("%s %s returned %d %s", e.Method, e.Path, e.StatusCode, http.StatusText(e.StatusCode))
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

// AccountsPath is the Stream API's REST path to one of its /accounts routes,
// /api/accounts/accounts/<segments>, with each segment escaped.
func AccountsPath(segments ...string) string {
	return "/api/accounts/accounts/" + escapedPath(segments)
}

func AzureTenantsPath(segments ...string) string {
	return "/api/accounts/azure-tenants/" + escapedPath(segments)
}

func escapedPath(segments []string) string {
	escaped := make([]string, len(segments))
	for i, segment := range segments {
		escaped[i] = url.PathEscape(segment)
	}
	return strings.Join(escaped, "/")
}

// DoRESTRequest calls https://<host><path> with the credentials DoRequest sends: the
// api token or login token as the bearer token, and the workspace as the customer header.
// A non-nil body is sent as JSON, and a 2xx answer is decoded into a non-nil out.
// Any other answer is returned as an *APIError.
func (c *Client) DoRESTRequest(ctx context.Context, method, path string, body, out interface{}, secrets ...string) error {
	var reqBody io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encoding the %s %s body: %w", method, path, err)
		}
		reqBody = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("https://%s%s", c.Host, path), reqBody)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if c.Workspace != "" {
		req.Header.Set("customer", c.Workspace)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	tflog.Debug(ctx, "Stream Security REST call", map[string]interface{}{"method": method, "path": path, "status": resp.StatusCode})

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// Only the reason is kept, so the error body is capped; an answer is not.
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		if err != nil {
			return fmt.Errorf("reading the %s %s answer: %w", method, path, err)
		}
		return &APIError{Method: method, Path: path, StatusCode: resp.StatusCode, Detail: errorDetail(respBody, secrets), ID: detailsID(respBody)}
	}
	if out != nil {
		// Stream Security answers {"status": "OK", "data": <answer>}.
		var envelope struct {
			Data json.RawMessage `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
			return fmt.Errorf("decoding the %s %s answer: %w", method, path, err)
		}
		if err := json.Unmarshal(envelope.Data, out); err != nil {
			return fmt.Errorf("decoding the %s %s answer: %w", method, path, err)
		}
	}
	// A body closed unread closes its connection, so the next call would open another.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainedBody))
	return nil
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return defaultHTTPClient
}

func detailsID(body []byte) string {
	var parsed struct {
		Details struct {
			ID string `json:"id"`
		} `json:"details"`
	}
	_ = json.Unmarshal(body, &parsed)
	return parsed.Details.ID
}

func errorDetail(body []byte, secrets []string) string {
	text := strings.TrimSpace(string(body))
	var parsed struct {
		Detail json.RawMessage `json:"detail"`
		Error  json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &parsed) == nil {
		for _, raw := range []json.RawMessage{parsed.Detail, parsed.Error} {
			if len(raw) == 0 || string(raw) == "null" {
				continue
			}
			// A string, or as is: validation errors come as a list.
			var reason string
			if json.Unmarshal(raw, &reason) != nil {
				reason = string(raw)
			}
			text = reason
			break
		}
	}
	text = Redact(text, secrets...)
	if len(text) > maxErrorDetail {
		cut := maxErrorDetail
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut] + "..."
	}
	return text
}

func Redact(text string, secrets ...string) string {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		for _, spelling := range secretSpellings(secret) {
			text = strings.ReplaceAll(text, spelling, "(redacted)")
		}
	}
	return text
}

func secretSpellings(secret string) []string {
	escaped, htmlEscaped := jsonEscaped(secret, false), jsonEscaped(secret, true)
	spellings := []string{secret, escaped, htmlEscaped, asciiEscaped(escaped), asciiEscaped(htmlEscaped)}
	sort.SliceStable(spellings, func(i, j int) bool { return len(spellings[i]) > len(spellings[j]) })
	return spellings
}

func jsonEscaped(value string, escapeHTML bool) string {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(escapeHTML)
	_ = encoder.Encode(value)
	quoted := strings.TrimSuffix(encoded.String(), "\n")
	return quoted[1 : len(quoted)-1]
}

func asciiEscaped(text string) string {
	var escaped strings.Builder
	for _, r := range text {
		switch {
		case r < utf8.RuneSelf:
			escaped.WriteRune(r)
		case r > 0xFFFF:
			high, low := utf16.EncodeRune(r)
			fmt.Fprintf(&escaped, `\u%04x\u%04x`, high, low)
		default:
			fmt.Fprintf(&escaped, `\u%04x`, r)
		}
	}
	return escaped.String()
}
