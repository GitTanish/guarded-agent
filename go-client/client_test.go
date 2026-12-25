package guardedagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Mock sidecar: verified always conflicts; proposal reports rejected
// with a reason. WaitVerified must surface that reason (fr-test fix).
func TestWaitVerifiedSurfacesRejectionReason(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/proposals/req_1/verified", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"not approved","status":"pending"}`))
	})
	mux.HandleFunc("/v1/proposals/req_1", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"request_id": "req_1", "status": "rejected",
			"outcome": map[string]any{
				"status": "rejected", "actor": "alice@corp",
				"reason": "duplicate append - task already complete",
			},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &Client{BaseURL: srv.URL}
	_, err := c.WaitVerified(context.Background(), "req_1",
		10*time.Millisecond, 5*time.Second)
	var rej *RejectedError
	if !errors.As(err, &rej) {
		t.Fatalf("expected RejectedError, got %v", err)
	}
	if rej.Status != "rejected" || rej.Reason != "duplicate append - task already complete" {
		t.Fatalf("unexpected rejection: %+v", rej)
	}
}

// Role-split: approve must carry the approver token, propose the
// proposer token, never the other one.
func TestRoleSplitTokens(t *testing.T) {
	var approveAuth, proposeAuth string
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/proposals", func(w http.ResponseWriter, r *http.Request) {
		proposeAuth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"request_id": "req_9", "status": "pending",
			"action_digest": "d", "summary": "s", "deduplicated": false,
		})
	})
	mux.HandleFunc("/v1/proposals/req_9/approve", func(w http.ResponseWriter, r *http.Request) {
		approveAuth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "approved"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, ProposerToken: "prop", ApproverToken: "appr", Token: "legacy"}
	if _, err := c.Propose(context.Background(), "write_file",
		map[string]any{"tool": "write_file"}, "s", "go-agent", 60); err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if proposeAuth != "Bearer prop" {
		t.Fatalf("propose used %q, want Bearer prop", proposeAuth)
	}
	if err := c.Approve(context.Background(), "req_9", "alice@corp", ""); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if approveAuth != "Bearer appr" {
		t.Fatalf("approve used %q, want Bearer appr", approveAuth)
	}
}

func TestWaitVerifiedReturnsPayload(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/proposals/req_2/verified", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"request_id":     "req_2",
			"action":         map[string]any{"tool": "append_file", "path": "x.txt", "content": "hi\n"},
			"canonical_json": `{"content":"hi\n","path":"x.txt","tool":"append_file"}`,
			"action_digest":  "abc123",
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &Client{BaseURL: srv.URL}
	v, err := c.WaitVerified(context.Background(), "req_2",
		10*time.Millisecond, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitVerified: %v", err)
	}
	if v.ActionDigest != "abc123" || len(v.Action) == 0 {
		t.Fatalf("unexpected verified payload: %+v", v)
	}
}
