// Package guardedagent is a Go client for the guarded-agent sidecar
// (guarded-agent serve). It implements the propose -> approve -> verified
// loop over HTTP; tool execution always happens client-side on the
// verified payload returned by the server.
//
// Rejection reasons are surfaced to the caller (RejectedError.Reason):
// a client that drops them will retry blindly, which is exactly the
// semantic-retry loop observed in live testing.
package guardedagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client talks to one guarded-agent sidecar instance.
type Client struct {
	BaseURL string // e.g. http://127.0.0.1:8765 (no trailing slash needed)
	// Token is the legacy single bearer token (both roles).
	Token string
	// ProposerToken authenticates screen/propose/status/verified calls.
	// Takes precedence over Token for those calls.
	ProposerToken string
	// ApproverToken authenticates approve/reject calls. Takes precedence
	// over Token for those calls.
	ApproverToken string
	HTTP          *http.Client
}

func (c *Client) tokenFor(role string) string {
	if role == "approver" {
		if c.ApproverToken != "" {
			return c.ApproverToken
		}
	} else if c.ProposerToken != "" {
		return c.ProposerToken
	}
	return c.Token
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

// HTTPError is a non-2xx response from the sidecar.
type HTTPError struct {
	Status int
	Body   string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("guarded-agent: HTTP %d: %s", e.Status, e.Body)
}

// Proposal is the server's create-proposal response.
type Proposal struct {
	RequestID    string `json:"request_id"`
	Status       string `json:"status"`
	ActionDigest string `json:"action_digest"`
	Summary      string `json:"summary"`
	Deduplicated bool   `json:"deduplicated"`
}

// Verified is the payload the server has verified and authorized.
type Verified struct {
	RequestID     string          `json:"request_id"`
	Action        json.RawMessage `json:"action"`
	CanonicalJSON string          `json:"canonical_json"`
	ActionDigest  string          `json:"action_digest"`
}

// RejectedError means the proposal reached a terminal non-approved
// state (rejected / expired / cancelled). Reason is the approver's
// recorded reason when present - feed it back into your agent loop.
type RejectedError struct {
	RequestID string
	Status    string
	Reason    string
}

func (e *RejectedError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("guarded-agent: proposal %s ended %s: %s",
			e.RequestID, e.Status, e.Reason)
	}
	return fmt.Sprintf("guarded-agent: proposal %s ended %s", e.RequestID, e.Status)
}

// Screening is the parsed /v1/screen result (subset of fields).
type Screening struct {
	Verdict          string `json:"verdict"`
	InspectionStatus string `json:"inspection_status"`
	PrimaryCategory  string
	PrimarySeverity  string
	PrimaryReason    string
}

type screenResponse struct {
	Verdict          string `json:"verdict"`
	InspectionStatus string `json:"inspection_status"`
	PrimaryFinding   *struct {
		Category string `json:"category"`
		Severity string `json:"severity"`
		Reason   string `json:"reason"`
	} `json:"primary_finding"`
}

// decode issues a request with the proposer token (default role).
func (c *Client) decode(ctx context.Context, method, path string, body any, out any) (int, error) {
	return c.decodeRole(ctx, method, path, body, out, "proposer")
}

func (c *Client) decodeRole(ctx context.Context, method, path string, body any, out any, role string) (int, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method,
		strings.TrimSuffix(c.BaseURL, "/")+path, reader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := c.tokenFor(role); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, &HTTPError{Status: resp.StatusCode, Body: string(data)}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode response: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// Health checks the sidecar is up. Unauthenticated.
func (c *Client) Health(ctx context.Context) error {
	_, err := c.decode(ctx, http.MethodGet, "/v1/health", nil, nil)
	return err
}

// Screen inspects a message (e.g. tool output about to enter your
// agent's context) with the sidecar's sanitization classifier.
func (c *Client) Screen(ctx context.Context, sender, recipient string, content any) (Screening, error) {
	var raw screenResponse
	_, err := c.decode(ctx, http.MethodPost, "/v1/screen", map[string]any{
		"sender": sender, "recipient": recipient, "content": content,
	}, &raw)
	if err != nil {
		return Screening{}, err
	}
	out := Screening{Verdict: raw.Verdict, InspectionStatus: raw.InspectionStatus}
	if raw.PrimaryFinding != nil {
		out.PrimaryCategory = raw.PrimaryFinding.Category
		out.PrimarySeverity = raw.PrimaryFinding.Severity
		out.PrimaryReason = raw.PrimaryFinding.Reason
	}
	return out, nil
}

// Propose submits an action for approval. The action is a JSON object
// (typically {"tool": ..., "path": ..., "content": ...}); it is stored
// and digest-bound by the server exactly as sent.
func (c *Client) Propose(ctx context.Context, tool string, action map[string]any,
	summary, requestedBy string, ttlSeconds int) (Proposal, error) {
	if ttlSeconds <= 0 {
		ttlSeconds = 300
	}
	var p Proposal
	_, err := c.decode(ctx, http.MethodPost, "/v1/proposals", map[string]any{
		"tool": tool, "action": action, "summary": summary,
		"requested_by": requestedBy, "ttl_seconds": ttlSeconds,
	}, &p)
	return p, err
}

type proposalStatus struct {
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
	Outcome   *struct {
		Status string  `json:"status"`
		Actor  *string `json:"actor"`
		Reason *string `json:"reason"`
	} `json:"outcome"`
}

// WaitVerified polls until the proposal is approved (returns the
// verified payload), terminally rejected/expired (RejectedError with
// the approver's reason), or ctx/timeout ends.
func (c *Client) WaitVerified(ctx context.Context, requestID string,
	pollInterval, timeout time.Duration) (Verified, error) {

	if pollInterval <= 0 {
		pollInterval = 250 * time.Millisecond
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	for {
		var v Verified
		_, err := c.decode(ctx, http.MethodGet,
			"/v1/proposals/"+requestID+"/verified", nil, &v)
		if err == nil {
			return v, nil
		}
		if he, ok := err.(*HTTPError); ok && he.Status == http.StatusConflict {
			var st proposalStatus
			if _, err2 := c.decode(ctx, http.MethodGet,
				"/v1/proposals/"+requestID, nil, &st); err2 == nil {
				state := st.Status
				reason := ""
				if st.Outcome != nil {
					state = st.Outcome.Status
					if st.Outcome.Reason != nil {
						reason = *st.Outcome.Reason
					}
				}
				if state != "pending" && state != "" {
					return Verified{}, &RejectedError{
						RequestID: requestID, Status: state, Reason: reason}
				}
			}
		} else if ctx.Err() != nil {
			return Verified{}, ctx.Err()
		} else if _, ok := err.(*HTTPError); !ok {
			return Verified{}, err
		}
		select {
		case <-ctx.Done():
			return Verified{}, ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

// Approve records an approval. If the server holds the approver key it
// signs server-side; otherwise pass a valid Ed25519 signature (base64)
// over (request_id, action_digest, responder) from identity.sign_decision
// on the Python side.
func (c *Client) Approve(ctx context.Context, requestID, responder, signature string) error {
	body := map[string]any{"responder": responder}
	if signature != "" {
		body["signature"] = signature
	}
	_, err := c.decodeRole(ctx, http.MethodPost,
		"/v1/proposals/"+requestID+"/approve", body, nil, "approver")
	return err
}

// Reject records a rejection with a reason. The reason is durable and
// returned to the proposer via WaitVerified's RejectedError.Reason.
func (c *Client) Reject(ctx context.Context, requestID, responder, reason string) error {
	_, err := c.decodeRole(ctx, http.MethodPost,
		"/v1/proposals/"+requestID+"/reject", map[string]any{
			"responder": responder, "reason": reason,
		}, nil, "approver")
	return err
}
