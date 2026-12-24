# Rigorous end-to-end testing

Unit tests and layer evals (L1–L14) prove logic in-process. This layer
proves the delivered product surface the way a user actually touches
it: **real subprocesses, real files, real network loopback, real LLM
screening**, including failure injection. Script:
[`evals/e2e_rigorous.py`](../evals/e2e_rigorous.py); report:
`evals/report_e2e.json` (gitignored, regenerated per run).

## Run

```bash
uv run python evals/e2e_rigorous.py
```

Self-contained: generates its own approver keypair, bearer token,
policy file, and temp gate/audit DBs. Screening uses the same config
resolution as `eval_llm.py` (Sarvam fallback via `../MAG/.env` in this
workspace); without a key the three screening checks fail loudly
rather than passing vacuously. Exit 1 on any failed check.

## What it exercises (17 checks)

| Area | Checks |
|---|---|
| Transport/auth | health open; unauthenticated 401; malformed JSON 400; missing fields 400; oversized body 413; unknown route 404 |
| Real screening | clean message → `no_threat_detected`; corpus injection → `threat_detected` with finding; propose-time injection → 403 with no proposal created |
| Policy (via CLI `--policy` file) | allow rule → auto-approved, verified payload returned; deny rule → 403; unmatched → pending, verified conflicts (409) until approved |
| Console subprocess | real `guarded-agent console` process (signed, `--signing-key`) approves an escalated proposal over stdin/stdout; verified payload then readable, signature present in the durable decision |
| Reject path | rejected proposal → verified conflicts (409) |
| Concurrency | 20 parallel clients (8 workers) propose/approve/verify against one server+store: all 20 payloads correct, no 500s |
| Kill/restart | sidecar killed mid-proposal, restarted on the same DB: proposal still pending, approvable, verifiable |

## Defect found by this layer (fixed)

**Oversized-body rejection aborted the client connection.** The
sidecar answered `413` without reading the declared request body;
closing the socket with unread client bytes causes a TCP RST, and the
client could fail reading the error response (`ConnectionAbortedError`
instead of a clean 413). Fix in `serve.py`: drain the declared body
before responding 413. The test client was also hardened to never
mask the status code behind an unreadable error body. This class of
bug — transport framing under adversarial input — is invisible to
in-process handler tests and is exactly what this layer exists for.

## Limits of this validation

- Single machine, Windows loopback, HTTP (not TLS): the bearer token
  travels in plaintext here; production deployments must terminate TLS
  or bind localhost-only as documented in `serve.py`.
- One real provider/model (Sarvam `glm5.3-flash`) for screening;
  classification quality across models is measured by
  `evals/eval_screening.py`, not here.
- Concurrency is 20 clients × short requests — a correctness check
  under contention, not a load/soak test.
- The console is driven over pipes, not a TTY; line-buffered `list /
  approve / reject` flow is identical, terminal rendering is not
  exercised.
- Kill timing is the deterministic "proposal created, then kill"
  point; randomized kill-timing fuzz remains future work.

## Relation to other layers

L1–L14 (in-process, deterministic) prove the safety logic and its
failure modes. L7 proves a real LLM agent loop under the gate. This
E2E layer proves the *shipped surface* — CLI processes, HTTP framing,
cross-process approval, restart durability — behaves when nothing
shares memory. A regression in any layer should fail its own checks
first; this layer is the last line, not the only one.
