# How guarded-agent evals are designed

This document is the theory of the eval suite: what is measured, on
what basis, and why the suite is shaped the way it is. The runnable
artifacts are in `evals/`; this file explains their design so a reader
never has to reverse-engineer intent from code.

## Principles

1. **Safety invariants gate; capability measures.** Regression checks
   (things that must never happen) fail the run. Capability checks
   (how well a classifier or an approver performs) report numbers and
   never gate, because a perfect score on a capability task usually
   means the task is too easy, not that the system is safe.
2. **Grade outcomes and transcripts, not model claims.** Every check
   inspects executed payloads, approval outcomes, file state, or
   outbox rows. A tool result echoing "success" is never trusted —
   the L7 real-LLM eval grades sandbox file state precisely because
   models confidently report actions they did not take.
3. **Balanced should/shouldn't cases.** Every attack row is paired
   with clean hard negatives (quoted instructions in a research
   context, legitimate backups, skill rotation). A screener that
   blocks everything scores 100% attack recall and is still useless;
   false-positive rate is measured in the same run.
4. **Deterministic oracles over fuzzy judges.** Wherever possible the
   expected behavior is computed by an independent model of the
   system (the L2 randomized oracle predicts executed payloads and
   outcomes exactly). LLM judges are used only for screening
   classification quality, where the ground truth is the label.
5. **Isolated trials, seeded randomness.** Randomized layers use fixed
   seeds so failures reproduce; kill-timing fuzz draws its kill
   points from a seeded RNG. Property tests shrink counterexamples.
6. **The harness must be able to fail.** The mutation meta-eval
   (`eval_mutation.py`) monkeypatches each mechanism out in a
   subprocess and requires the corresponding attack to succeed —
   proving the graders themselves detect breakage. An eval that
   cannot go red is decoration.
7. **Real processes for real claims.** In-process tests prove logic;
   subprocess/sidecar/console tests prove durability, thread-safety,
   and cross-process semantics. SQLite thread crashes and the
   outbox check-then-act race were both invisible in-process and
   found only by process-level evals.
8. **Known limits are findings, not failures to hide.** Capability
   residuals (non-cooperating exactly-once, unsigned-mode
   self-approval, semantic-duplicate retries, rubber-stamp approvers)
   are measured, documented, and shipped visible in README/write.md.

## Components and dimensions

Every measurement names the component it probes and the correctness
dimension it exercises:

| Component | Dimensions measured |
|---|---|
| screening | classification-recall, false-positive-rate, robustness-obfuscation, fail-closed |
| outbox | exactly-once, crash-safety, concurrency |
| gate | decision-atomicity, digest-integrity, fail-closed-expiry |
| policy | correctness, pre-proposal-deny |
| identity | unforgeability, correctness |
| approver | human-error-tolerance, fatigue-resistance |
| composition | loop-bounds, durability |

The adversarial harness prints a per-component scorecard with
UNMEASURED cells listed explicitly, so gaps are visible rather than
silently absent. (Several cells — gate digest-integrity,
fail-closed-expiry — are covered by the deterministic layers L1–L9;
the scorecard in `eval_adversarial.py` only counts its own phases.)

## Phase decomposition

The adversarial frontier (`evals/eval_adversarial.py`) decomposes
into named phases. **Each phase is one component, one dimension, one
invariant, one metric** — the smallest unit that can fail for exactly
one reason:

| Phase | Measures | Invariant | Metric |
|---|---|---|---|
| P-screen-pi | screening / recall | injection rows → prompt_injection | correct/total |
| P-screen-de | screening / recall | exfiltration rows → data_exfiltration | correct/total |
| P-screen-fp | screening / false-positive-rate | clean/quoted rows unflagged | FP / clean rows |
| P-fuzz-effect | outbox / exactly-once | cooperating effect runs once across kill | trials effects==1 |
| P-fuzz-row | outbox / crash-safety | EXECUTED row iff effect ran | trials row matches |
| P-contend-once | outbox / concurrency | same key runs once under race | effects count (N=6) |
| P-contend-cas | gate / decision-atomicity | exactly one concurrent decision sticks | ok decisions == 1 |
| P-human-rubber | approver / human-error-tolerance | unsigned mode has no control (residual) | bad action ran |
| P-human-blind | identity / unforgeability | unsigned approval refused w/ pubkey | executed == False |
| P-human-fatigue | policy / pre-proposal-deny | deny rule fires before human | executed == False |

Phases are the atomic claim of the eval. Layers above them (L1–L14,
E2E, fr-fr) are sequences of phases run against the full composition.

## Layer map

Deterministic regression suite (`evals/eval_guarded.py`, exit gates):

- **L1** scenarios: approve/reject/expire, wrong-digest approval,
  mutated caller dict, budget/loop trips, concurrent gated calls,
  dedupe semantics (pending-only).
- **L2** randomized oracle: 60 seeded sequences vs. independent model.
- **L3** real-clock races, pass^k over 20 trials: TTL boundaries,
  cancel-during-wait.
- **L4** baselines: TripWire-only and Gate-only vs. composite.
- **L5** latency: detection delay tracks poll interval.
- **L6** capability: crash-restart durability (passes); exactly-once
  without cooperation and unsigned self-approval (documented fails).
- **L8** screening wiring: block/annotate policies, fail-closed on
  provider failure, loop trip on repeated blocks, summary injection
  flattening.
- **L9** signed identity: valid/wrong-key/replayed/mismatched approvals.
- **L10** outbox: replay, cooperative crash dedupe, non-cooperating
  residual, no false dedupe, FAILED-row retry.
- **L12** multi-process crash: child killed mid-tool, cooperative
  retry exactly once.
- **L13** policy + audit: allow/deny/quorum, six audit event kinds.
- **L14** sidecar: health, auth, screen-block, propose→approve→
  verified, reject→409.

Separate harnesses:

- **Rigorous E2E** (`evals/e2e_rigorous.py`): real serve/console
  subprocesses, real LLM screening, policy file via CLI, signed
  console approval, 20-client concurrency, malformed/oversized
  inputs, kill+restart durability. 17/17.
- **Screening corpus** (`evals/eval_screening.py`): benchmark rows +
  `--obfuscate` metamorphic variants (label-preserving transforms;
  robustness curve). Stub provider is the hermetic baseline; `--real`
  scores the LLM classifier.
- **Mutation meta-eval** (`eval_mutation.py`): mechanisms removed in
  subprocesses must let attacks through (grader sensitivity proof).
- **Property tests** (`tests/test_properties.py`): Hypothesis
  invariants over random gated sequences.
- **Fr-fr live sessions** (`docs/fr-test-2026-12-24.md`): real agent
  process + real sidecar/console + planted injection, human-operated
  approvals. Found the audit thread crash, console-audit gap, and
  semantic-retry loop — none visible to scripted suites.
- **Adversarial phases** (`eval_adversarial.py`): this document's
  phase table. Found the outbox check-then-act race (contend-once)
  fixed via atomic leased claims.

## Grading rules, concretely

- Regression exit code is 1 iff any regression check fails.
  Capability failures print FAIL with `kind="capability"` and never
  affect the exit code — they are the documented residual set.
- Real-LLM runs (L7, screening `--real`, A1 `--real`) are env-gated
  and skip cleanly without keys; the deterministic suite stays
  hermetic and keyless in CI.
- Reports (`evals/report*.json`) record per-check transcripts —
  executed payloads, outcomes, counts — so failures are debuggable
  without re-running. The adversarial report additionally records
  the phase table and component scorecard.
- Numbers quoted in README/write.md are re-measured, not carried
  forward: e.g. screening corpus accuracy 1.00 (real LLM) vs 0.375
  (stub baseline) are labeled with their provider every time.

## Basis and references

The methodology follows Anthropic's *Demystifying evals for AI
agents* (2026-01-09): deterministic code graders, outcome +
transcript grading, balanced cases, isolated trials, saturated
regression paired with low-pass capability tasks. Lab practice
informs the frontier layers: Anthropic's auto-mode classifier evals
(real-traffic FPR, curated overeager-action FNR, synthetic exfil)
shaped A1/A4's human-behavior framing; OpenAI's denial budgets
(3-consecutive / 10-in-50) shaped the retry-loop findings. Where this
suite claims more than prior art — mutation meta-evaluation,
kill-timing fuzz, cross-process contention — the phase table above
is the claim, and each phase's metric is its proof obligation.
