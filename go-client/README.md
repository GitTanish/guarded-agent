# guarded-agent // Go client

Go client SDK — lives inside the guarded-agent repo (this `go-client/`
folder) because it's part of the same project, the Go edge of the
Python core. Import path: `github.com/GitTanish/guarded-agent/go-client`.

Go client SDK for the guarded-agent sidecar
(`guarded-agent serve`). Pure HTTP/JSON — no shared database, no
schema parity requirements — so Go agents (and any language with an
HTTP client, following the same protocol) can use the full stack:
screening, policy, human approval, signature verification, verified
execution.

```go
client := &guardedagent.Client{BaseURL: "http://127.0.0.1:8765", Token: token}

proposal, err := client.Propose(ctx, "append_file", action,
    "append greeting", "go-agent", 300)

// ...a human approves via `guarded-agent console` or POST /v1/proposals/{id}/approve ...

verified, err := client.WaitVerified(ctx, proposal.RequestID,
    250*time.Millisecond, 24*time.Hour)
if rej, ok := err.(*guardedagent.RejectedError); ok {
    // rej.Reason carries the approver's recorded reason - feed it back
    // into your agent loop instead of retrying blindly.
}
// execute verified.Action locally
```

## Why a client, why not a Go rewrite

The gate's correctness rests on byte-exact canonical JSON digests and
idempotency fingerprints shared with the Python implementation. A Go
reimplementation of the gate must replicate those bytes perfectly or
verified payloads diverge. The sidecar protocol deliberately puts the
trust boundary at HTTP: the server proposes/approves/verifies, the
client executes. A Go *screening* service (stateless, no DB) is the
other natural Go component; a Go gate is not recommended.

## Demo

```bash
# terminal 1: Python sidecar (no classifier needed for the demo)
guarded-agent serve --db gate.db --port 8765 --approver-key approver.pem

# terminal 2:
GUARDED_AGENT_URL=http://127.0.0.1:8765 GUARDED_AGENT_TOKEN=... \
  go run ./cmd/frdemo
```

The demo's approver is a background goroutine calling the approve
endpoint after 1s (server signs with its key) — replace it with the
console subprocess or your own approval UI for a real human.
