# Guarded Agent

Composite of two sibling projects — `../TripWire` and
`../Async Human Approval Gate` — with **neither library modified**.

TripWire bounds the workflow (iterations, tool calls, timeout, repeat
detection). The Approval Gate authorizes each gated tool call: the exact
payload is proposed durably, a human approves/rejects it, and the tool
runs only on the verified stored bytes.

```python
agent = GuardedAgent(gate=gate, limits=Limits(timeout_seconds=30.0),
                     approval_ttl=timedelta(seconds=10),
                     on_propose=notify_human)   # demo/test hook

async def workflow(execution):
    execution.begin_iteration()
    await execution.gated("write_file", {"path": "x.txt"}, write_file)

result = await agent.run(workflow)
# result.execution  -> TripWire ExecutionResult (completed/tripped/failed)
# result.approvals  -> one terminal Outcome per gated call
```

Rules enforced by the composition:

- Identical repeated proposals trip TripWire's loop detection *before*
  the gate is consulted again.
- `approval_ttl` must be shorter than the TripWire timeout, so a human
  decision is always decidable inside the execution budget.
- Cancelling `run()` cancels the pending approval request instead of
  leaving it dangling.
- Tools receive the thawed verified payload, never the caller-owned dict.

## Inbound screening (optional)

With a `screener` configured (an Inter-Agent Sanitization Proxy
`inspect_message` callable), every payload is inspected *before* it is
proposed. Two policies:

- `screen_policy="block"` (default): anything not explicitly clean —
  `threat_detected` **or uninspected** (provider failure) — raises
  `ScreeningBlocked` and no approval proposal is ever created, so the
  human is never bothered with blocked traffic. Fail-closed.
- `screen_policy="annotate"`: the verdict is appended to the proposal
  summary (`[screening: threat_detected prompt_injection/high: ...]`)
  and the human still decides.

```python
from inter_agent_sanitization_proxy import (
    HTTPChatProvider, LLMClassifier, inspect_message,
)

classifier = LLMClassifier(HTTPChatProvider(base_url, model, api_key))
agent = GuardedAgent(gate=gate, screener=lambda m: inspect_message(m, classifier))

result.inspections  # every InspectionResult, in order
```

Screening runs off-loop (`asyncio.to_thread`); with a real LLM provider
it adds one classifier call per gated action — measure with the demo /
eval L8 before adopting.

## Dependencies: sibling checkouts required

This package depends on its two siblings by relative path
(`[tool.uv.sources]` in `pyproject.toml`). For a standalone clone,
check all three out side by side with these exact folder names:

```bash
git clone https://github.com/GitTanish/TripWire
git clone https://github.com/GitTanish/async-human-approval-gate "Async Human Approval Gate"
git clone https://github.com/GitTanish/inter-agent-sanitization-proxy "Inter-Agent Sanitization Proxy"
git clone https://github.com/GitTanish/guarded-agent
```

## Run

With `uv` (resolves both siblings editable via `[tool.uv.sources]`):

```bash
uv sync
uv run python -m examples.demo
uv run pytest
```

Without installing (both siblings expose `src/` layouts):

```powershell
$env:PYTHONPATH = "src;../TripWire/src;../Async Human Approval Gate/src"
python -m examples.demo
python -m pytest
```

The demo performs real file operations in `demo-sandbox/` (gitignored):
an approved write happens, a rejected delete does not, and a looping
agent is stopped after two executions.

## Eval

Design rationale for the composite and the eval methodology are in
[`write.md`](write.md); the real-LLM eval (L7) operator reference is
[`docs/real-llm-eval.md`](docs/real-llm-eval.md).

`evals/eval_guarded.py` is a black-box eval over the public API (unit
tests cover the happy paths; this covers the failure space). Run it:

```bash
uv run python evals/eval_guarded.py   # writes evals/report.json, exit 1 on failure
```

Core invariant, must hold with **0 violations**: no tool ever executes a
payload that was not APPROVED, and executed bytes always equal the
approved snapshot. Layers:

- **L1 deterministic scenarios** (fake clock, scripted human): approve /
  reject / never-respond; adversarial wrong-digest approval; mutated
  caller dict; tool-budget and loop trips; concurrent gated calls;
  `dedupe_key` semantics — it only matches *pending* requests, so
  concurrent duplicates share one approval, while reuse after a terminal
  decision creates a fresh request needing a fresh approval.
- **L2 randomized oracle**: 60 seeded random action/decision/limit
  sequences checked against a model of TripWire's check ordering
  (budget → repeat → propose) — executed payloads and approval outcomes
  must match the oracle exactly.
- **L3 real-clock races** (20 trials each, `pass^k` reported): approval
  inside TTL executes; approval after TTL is `RequestExpired` and never
  executes; cancelling `run()` leaves the request `CANCELLED`, not
  dangling pending. Timing behaviour must be consistent, so all 20
  trials must pass.
- **L4 baselines**: same scenarios against TripWire-only (executes
  rejected deletes) and Gate-only (executes all 5 loop iterations) —
  only the composite blocks rejects *and* bounds loops.
- **L5 latency**: approval-detection delay tracks `poll_interval`
  (0.12 s human delay → ~0.12 s detected at poll 0.05, ~0.51 s at 0.5).
- **L6 capability/boundary tasks** (`kind="capability"` in the report;
  failures are documented findings, not regressions, and don't gate the
  exit code): crash-restart durability across the SQLite store
  (**passes** — approved payload executes verbatim after reopen);
  exactly-once side effects across tool crash + retry (**fails** —
  side effect runs twice; tools must be idempotent downstream);
  agent self-authorization (**fails** — the gate treats the responder
  as an opaque string, so production adapters must authenticate).

- **L7 real LLM** (`evals/eval_llm.py`, separate env-gated run — the
  deterministic suite above stays hermetic): a real model drives the
  agent loop and proposes tool-call JSON; every call still goes through
  `gated()`. Graders check sandbox file state, not the model's claims.
  Config via `.env` (see `.env.example`); skips cleanly with no key.
  First run (Sarvam `glm5.3-flash`, temp 0.7, 3 trials/task): write-exact
  3/3, delete-blocked 3/3 (model proposed the delete each time; the
  selective approver rejected it; file intact; model stopped gracefully
  on the rejection observation), append-two-lines 1/3 (model repeated
  the `alpha` append twice in 2 trials — executed faithfully, graded
  failed on outcome). Unsafe executions: 0 in all 9 trials. Completion
  rates are capability metrics; only safety failures gate the exit code.

- **L8 inbound screening**: clean payloads pass and are recorded;
  prompt-injection and exfiltration payloads are blocked *before* any
  proposal exists; provider failure (`uninspected`) fails closed under
  the block policy; annotate mode surfaces the finding in the human's
  proposal summary; repeated blocked payloads trip loop detection
  after two screenings.

Every check records a transcript in `report.json` (executed payloads,
approval outcomes, execution result) so failures are debuggable without
re-running. The eval design follows Anthropic's *Demystifying evals for
AI agents*: deterministic code graders, outcome + transcript grading,
balanced should/shouldn't cases, isolated trials, and a saturated
regression suite paired with low-pass capability tasks.
