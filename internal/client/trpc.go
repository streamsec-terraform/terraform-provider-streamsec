package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// TRPCQuery calls the tRPC query https://<host>/trpc/<procedure> with input as the
// URL-encoded JSON "input" parameter, and decodes the answer's result.data into a non-nil out.
func (c *Client) TRPCQuery(ctx context.Context, procedure string, input, out interface{}) error {
	path := "/trpc/" + procedure
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			return fmt.Errorf("encoding the %s input: %w", procedure, err)
		}
		path += "?input=" + url.QueryEscape(string(encoded))
	}
	return c.doTRPC(ctx, http.MethodGet, path, procedure, nil, out)
}

// TRPCMutation calls the tRPC mutation https://<host>/trpc/<procedure> with input as the JSON body.
func (c *Client) TRPCMutation(ctx context.Context, procedure string, input, out interface{}) error {
	var body []byte
	if input != nil {
		var err error
		if body, err = json.Marshal(input); err != nil {
			return fmt.Errorf("encoding the %s input: %w", procedure, err)
		}
	}
	return c.doTRPC(ctx, http.MethodPost, "/trpc/"+procedure, procedure, body, out)
}

func (c *Client) doTRPC(ctx context.Context, method, path, procedure string, body []byte, out interface{}) error {
	var reqBody io.Reader
	if body != nil {
		reqBody = bytes.NewReader(body)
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

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		if err != nil {
			return fmt.Errorf("reading the %s answer: %w", procedure, err)
		}
		return trpcError(method, "/trpc/"+procedure, resp.StatusCode, respBody)
	}
	var envelope struct {
		Result struct {
			Data json.RawMessage `json:"data"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return fmt.Errorf("decoding the %s answer: %w", procedure, err)
	}
	if out != nil {
		if err := json.Unmarshal(envelope.Result.Data, out); err != nil {
			return fmt.Errorf("decoding the %s answer: %w", procedure, err)
		}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainedBody))
	return nil
}

// trpcError is an *APIError from a tRPC error body: StatusCode is error.data.httpStatus
// (else the HTTP status), Detail is error.message plus " (<error.data.reason>)".
func trpcError(method, path string, status int, body []byte) *APIError {
	var parsed struct {
		Error struct {
			Message string `json:"message"`
			Data    struct {
				HTTPStatus int    `json:"httpStatus"`
				Reason     string `json:"reason"`
			} `json:"data"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &parsed) != nil || parsed.Error.Message == "" {
		return &APIError{Method: method, Path: path, StatusCode: status, Detail: errorDetail(body, nil)}
	}
	if parsed.Error.Data.HTTPStatus != 0 {
		status = parsed.Error.Data.HTTPStatus
	}
	detail := parsed.Error.Message
	if parsed.Error.Data.Reason != "" {
		detail += " (" + parsed.Error.Data.Reason + ")"
	}
	return &APIError{Method: method, Path: path, StatusCode: status, Detail: detail}
}
