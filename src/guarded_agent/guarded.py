"""Compose TripWire, the Async Human Approval Gate, and (optionally) the
Inter-Agent Sanitization Proxy.

TripWire bounds the workflow (iterations, tool calls, time, repeats).
The Approval Gate authorizes each gated tool call: the exact payload is
proposed durably, a human approves or rejects it, and the tool runs only
on the verified stored bytes. With a screener configured, each payload
is additionally inspected inbound before it is proposed. No library is
modified.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Literal, TypeVar

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from approval_gate import (
    ApprovalGate,
    Outcome,
    Proposal,
    Status,
    canonicalize_action,
    sha256_hex,
    thaw_json,
)
from inter_agent_sanitization_proxy import InspectionResult, Message, Verdict
from tripwire import ExecutionResult, Limits, Tripwire

from .audit import AuditLog
from .identity import signature_from_reason, sign_decision, verify_decision
from .outbox import Outbox, _execution_key
from .policy import (
    PolicyDecision,
    PolicyDenied,
    PolicyEngine,
    QuorumNotMet,
)

T = TypeVar("T")
Tool = Callable[[dict[str, Any]], Awaitable[T]]
Workflow = Callable[["GuardedExecution"], Awaitable[Any]]
OnPropose = Callable[[Proposal], None]
Screener = Callable[[Message], InspectionResult]
ScreenPolicy = Literal["block", "annotate"]

_MAX_SUMMARY = 2_000  # approval_gate.gate._MAX_SUMMARY


def _one_line(text: str) -> str:
    """Render untrusted classifier text for the human's approval summary.

    Finding reasons are model/provider-generated: they must not be able
    to drive the terminal or forge extra summary lines. Mirrors the
    approval gate's safe_terminal/one_line escaping.
    """
    escaped: list[str] = []
    for character in text:
        if character in "\n\t" or character.isprintable():
            escaped.append(character)
        elif ord(character) <= 0xFF:
            escaped.append(f"\\x{ord(character):02x}")
        else:
            escaped.append(f"\\u{ord(character):04x}")
    return " ".join("".join(escaped).split())[:180]


class ApprovalDenied(Exception):
    """Raised inside the workflow when a gated action is not approved."""

    def __init__(self, outcome: Outcome) -> None:
        self.outcome = outcome
        super().__init__(
            f"approval {outcome.status.value} for request {outcome.request_id}"
        )


class ScreeningBlocked(Exception):
    """Raised when inbound screening blocks a gated action pre-proposal."""

    def __init__(self, inspection: InspectionResult) -> None:
        self.inspection = inspection
        finding = inspection.primary_finding
        detail = (
            f"{finding.category.value}/{finding.severity.value}"
            if finding is not None
            else inspection.failure_reason or "inspection failed"
        )
        super().__init__(
            f"screening {inspection.verdict.value} ({detail}) "
            f"status={inspection.inspection_status.value}"
        )


class UnverifiedApproval(Exception):
    """Raised when an approved outcome fails signature/identity checks."""


@dataclass(frozen=True)
class GuardedResult:
    execution: ExecutionResult
    approvals: tuple[Outcome, ...]
    inspections: tuple[InspectionResult, ...] = ()
    policies: tuple[PolicyDecision, ...] = ()

    @property
    def ok(self) -> bool:
        return self.execution.ok


@dataclass
class GuardedAgent:
    gate: ApprovalGate
    limits: Limits | None = None
    workflow_id: str = "guarded-agent"
    requested_by: str = "agent:guarded"
    approval_ttl: timedelta = timedelta(seconds=30)
    poll_interval: float = 0.1
    on_propose: OnPropose | None = None
    screener: Screener | None = None
    # "block": anything not explicitly clean (threat or uninspected) never
    # reaches the gate. "annotate": screening runs, the verdict is appended
    # to the proposal summary for the human, who still decides.
    screen_policy: ScreenPolicy = "block"
    # Signed approval identity: when set, an approval executes only if its
    # durable decision carries a valid signature from this public key
    # (see identity.approve_signed) -- an agent approving itself without
    # the private key cannot authorize execution.
    approver_public_key: Ed25519PublicKey | None = None
    expected_responder: str | None = None
    # Durable execution outbox: intent recorded before the tool runs,
    # result after; retries replay instead of re-executing (see outbox.py).
    outbox: Outbox | None = None
    # Policy engine: allow/deny/quorum rules evaluated after screening,
    # before proposing to a human. Policy auto-approvals are signed with
    # policy_private_key and verified against policy_public_key when set;
    # if a human signature is required but no policy key is configured,
    # allow rules fall through to the human flow.
    policy: PolicyEngine | None = None
    policy_public_key: Ed25519PublicKey | None = None
    policy_private_key: Ed25519PrivateKey | None = None
    # Unified audit trail across screening/policy/proposals/execution.
    audit: AuditLog | None = None
    _tripwire: Tripwire = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.limits = self.limits or Limits()
        self._tripwire = Tripwire(self.limits)

    async def run(self, workflow: Workflow) -> GuardedResult:
        # A human must be able to decide inside the execution budget;
        # otherwise TripWire would cancel the approval wait mid-flight.
        if self.approval_ttl >= timedelta(seconds=self.limits.timeout_seconds):
            raise ValueError(
                "approval_ttl must be shorter than the TripWire timeout "
                f"({self.approval_ttl} >= {self.limits.timeout_seconds}s); "
                "raise timeout_seconds or lower approval_ttl"
            )
        # Quorum runs n sequential approvals; total wait can reach
        # n * approval_ttl. The last approver must still be decidable
        # inside the TripWire budget.
        if self.policy is not None:
            for rule in self.policy.rules:
                if rule.action == "quorum":
                    total = rule.quorum * self.approval_ttl
                    if total >= timedelta(seconds=self.limits.timeout_seconds):
                        raise ValueError(
                            f"quorum rule {rule.name!r} needs "
                            f"{rule.quorum} * approval_ttl ({total}) within "
                            f"TripWire timeout "
                            f"({self.limits.timeout_seconds}s); "
                            "raise timeout_seconds or lower approval_ttl")
        approvals: list[Outcome] = []
        inspections: list[InspectionResult] = []
        policies: list[PolicyDecision] = []

        async def wrapped(execution) -> None:
            await workflow(
                GuardedExecution(execution, self, approvals, inspections, policies)
            )

        result = await self._tripwire.execute(wrapped)
        if self.audit is not None:
            self.audit.record(
                "run", outcome=result.reason.value,
                detail=f"status={result.status.value} error={result.error or ''}",
            )
        return GuardedResult(
            execution=result,
            approvals=tuple(approvals),
            inspections=tuple(inspections),
            policies=tuple(policies),
        )


class GuardedExecution:
    """TripWire execution plus gated tool calls. Delegates everything else."""

    def __init__(
        self,
        execution,
        agent: GuardedAgent,
        approvals: list[Outcome],
        inspections: list[InspectionResult] | None = None,
        policies: list[PolicyDecision] | None = None,
    ) -> None:
        self.execution = execution
        self._agent = agent
        self._approvals = approvals
        self._inspections = inspections if inspections is not None else []
        self._policies = policies if policies is not None else []

    def _audit(self, kind: str, **kw) -> None:
        if self._agent.audit is not None:
            self._agent.audit.record(kind, **kw)

    def begin_iteration(self) -> None:
        self.execution.begin_iteration()

    async def _screen(self, tool_name: str, proposed: Mapping[str, Any]) -> str:
        """Inspect the payload inbound; return an annotation note (or raise)."""
        agent = self._agent
        if agent.screener is None:
            return ""
        digest = sha256_hex(canonicalize_action(proposed))
        message = Message(
            sender=agent.requested_by,
            recipient=f"tool:{tool_name}",
            content=dict(proposed),
            metadata={"tool": tool_name},
            message_id=f"screen-{digest[:16]}",
        )
        # Screening may block on a provider HTTP call; keep it off-loop.
        inspection = await asyncio.to_thread(agent.screener, message)
        self._inspections.append(inspection)
        self._audit(
            "screening", tool=tool_name, outcome=inspection.verdict.value,
            detail=(
                f"{inspection.primary_finding.category.value}/"
                f"{inspection.primary_finding.severity.value}"
                if inspection.primary_finding is not None
                else inspection.failure_reason or ""
            ),
        )
        if inspection.verdict is Verdict.NO_THREAT_DETECTED:
            return ""
        finding = inspection.primary_finding
        detail = _one_line(
            f"{finding.category.value}/{finding.severity.value}: {finding.reason}"
            if finding is not None
            else inspection.failure_reason or "inspection failed"
        )
        if agent.screen_policy == "block":
            raise ScreeningBlocked(inspection)
        return f" [screening: {inspection.verdict.value} {detail}]"

    def _verify_signature(
        self, outcome: Outcome, public_key, expected_actor: str | None
    ) -> None:
        if public_key is None:
            return
        if expected_actor is not None and outcome.actor != expected_actor:
            raise UnverifiedApproval(
                f"responder {outcome.actor!r} != expected {expected_actor!r} "
                f"for request {outcome.request_id}"
            )
        signature = signature_from_reason(outcome.reason)
        if signature is None or not verify_decision(
            public_key,
            signature,
            request_id=outcome.request_id,
            action_digest=outcome.action_digest,
            responder=outcome.actor or "",
        ):
            raise UnverifiedApproval(
                f"missing/invalid approval signature for request {outcome.request_id}"
            )

    def _verify_approval(self, outcome: Outcome) -> None:
        agent = self._agent
        self._verify_signature(
            outcome, agent.approver_public_key, agent.expected_responder
        )

    async def _execute(self, tool_name, tool, verified, execution_key):
        # The tool gets the verified stored payload, never the
        # caller-owned dict that was proposed.
        payload = thaw_json(verified.action)
        agent = self._agent
        if agent.outbox is None:
            result = await tool(payload)
            self._audit("execution", tool=tool_name,
                        request_id=verified.request_id, outcome="executed",
                        detail="no outbox configured")
            return result
        key = execution_key or verified.action_digest
        existing = agent.outbox.get(key)
        if existing is not None and existing["status"] == "executed":
            self._audit("execution", tool=tool_name,
                        request_id=verified.request_id, outcome="replayed",
                        detail=f"key={key}")
            return (
                json.loads(existing["result_json"])
                if existing["result_json"] is not None
                else None
            )
        if not agent.outbox.try_claim(key, tool_name, verified.action_digest):
            # Another process claimed this key (or already executed it).
            # Never run the tool here: poll for the winner's EXECUTED row
            # and replay its result. If the owner crashes mid-tool its
            # lease expires and this call reclaims the key (cooperating
            # tools dedupe downstream on current_execution_key()).
            import time as _time

            deadline = _time.monotonic() + 45.0
            claimed = False
            while _time.monotonic() < deadline:
                row = agent.outbox.get(key)
                if row is not None and row["status"] == "executed":
                    self._audit("execution", tool=tool_name,
                                request_id=verified.request_id,
                                outcome="replayed", detail=f"key={key} (claimed by peer)")
                    return (json.loads(row["result_json"])
                            if row["result_json"] is not None else None)
                if agent.outbox.try_claim(key, tool_name,
                                          verified.action_digest):
                    claimed = True
                    break
                await asyncio.sleep(0.05)
            if not claimed:
                raise RuntimeError(
                    f"execution key {key!r} claimed by another process and "
                    "never completed within the wait budget")
        token = _execution_key.set(key)
        try:
            result = await tool(payload)
        except Exception as exc:
            agent.outbox.mark_failed(key, f"{type(exc).__name__}: {exc}")
            self._audit("execution", tool=tool_name,
                        request_id=verified.request_id, outcome="failed",
                        detail=f"key={key} {type(exc).__name__}: {exc}")
            raise
        finally:
            _execution_key.reset(token)
        agent.outbox.mark_executed(key, result)
        self._audit("execution", tool=tool_name,
                    request_id=verified.request_id, outcome="executed",
                    detail=f"key={key}")
        return result

    def _propose(self, tool_name, proposed, summary_text, dedupe_key):
        agent = self._agent
        proposal = agent.gate.propose(
            workflow_id=agent.workflow_id,
            action=proposed,
            summary=summary_text[:_MAX_SUMMARY],
            requested_by=agent.requested_by,
            ttl=agent.approval_ttl,
            dedupe_key=dedupe_key,
        )
        self._audit("proposal", tool=tool_name,
                    request_id=proposal.request.id, outcome="pending",
                    detail=summary_text)
        return proposal

    async def _wait(self, proposal) -> Outcome:
        agent = self._agent
        try:
            outcome = await agent.gate.wait_async(
                proposal.request.id, poll_interval=agent.poll_interval
            )
        except asyncio.CancelledError:
            # Execution was cancelled (e.g. caller cancels run()):
            # close the pending request instead of leaving it to expire.
            with suppress(Exception):
                agent.gate.cancel(
                    proposal.request.id,
                    actor=agent.requested_by,
                    idempotency_key=f"cancel-{proposal.request.id}",
                )
            raise
        self._approvals.append(outcome)
        self._audit("decision", request_id=outcome.request_id,
                    outcome=outcome.status.value, detail=f"actor={outcome.actor}")
        return outcome

    async def _finish(self, tool_name, outcome, tool, execution_key, *, preverified=False):
        if outcome.status is not Status.APPROVED:
            raise ApprovalDenied(outcome)
        if not preverified:
            self._verify_approval(outcome)
        verified = self._agent.gate.verified_action(outcome)
        return await self._execute(tool_name, tool, verified, execution_key)

    async def _policy_allow(self, tool_name, proposed, base_summary, note,
                            decision, dedupe_key, tool, execution_key):
        agent = self._agent
        proposal = self._propose(
            tool_name, proposed,
            f"[policy:{decision.rule}] {base_summary}{note}", dedupe_key,
        )
        if agent.policy_private_key is not None:
            sig = sign_decision(
                agent.policy_private_key,
                request_id=proposal.request.id,
                action_digest=proposal.request.action_digest,
                responder=decision.actor,
            )
            reason = f"sig:{sig}"
        else:
            reason = f"policy:{decision.rule}"
        outcome = agent.gate.approve(
            proposal.request.id,
            responder=decision.actor,
            expected_digest=proposal.request.action_digest,
            idempotency_key=f"policy-{proposal.request.id}",
            reason=reason,
        )
        self._approvals.append(outcome)
        self._audit("decision", request_id=outcome.request_id,
                    outcome=outcome.status.value, detail=f"actor={outcome.actor}")
        self._verify_signature(outcome, agent.policy_public_key, decision.actor)
        return await self._finish(tool_name, outcome, tool, execution_key,
                                  preverified=True)

    async def _quorum(self, tool_name, proposed, base_summary, note,
                      decision, dedupe_key, tool, execution_key):
        agent = self._agent
        outcomes: list[Outcome] = []
        for i in range(decision.quorum):
            key = f"{dedupe_key}#q{i}" if dedupe_key else None
            proposal = self._propose(
                tool_name, proposed,
                f"{base_summary} [quorum {i + 1}/{decision.quorum} "
                f"rule:{decision.rule}]{note}",
                key,
            )
            if agent.on_propose is not None:
                agent.on_propose(proposal)
            outcome = await self._wait(proposal)
            if outcome.status is not Status.APPROVED:
                raise ApprovalDenied(outcome)
            self._verify_approval(outcome)
            outcomes.append(outcome)
        if len({o.actor for o in outcomes}) < decision.quorum:
            raise QuorumNotMet(outcomes, decision.quorum)
        return await self._finish(tool_name, outcomes[-1], tool, execution_key,
                                  preverified=True)

    async def gated(
        self,
        tool_name: str,
        action: Mapping[str, Any],
        tool: Tool[T],
        *,
        summary: str | None = None,
        dedupe_key: str | None = None,
        execution_key: str | None = None,
    ) -> T:
        agent = self._agent

        async def impl(proposed: Mapping[str, Any]) -> T:
            note = await self._screen(tool_name, proposed)
            base_summary = summary or f"{tool_name} requested by agent"
            decision = (
                agent.policy.decide(tool_name, proposed)
                if agent.policy is not None
                else PolicyDecision(action="escalate", reason="no policy engine configured")
            )
            self._policies.append(decision)
            self._audit("policy", tool=tool_name, outcome=decision.action,
                        detail=f"rule={decision.rule} {decision.reason}")
            if decision.action == "deny":
                raise PolicyDenied(decision)
            allow_effective = decision.action == "allow" and (
                agent.policy_public_key is not None
                or agent.approver_public_key is None
            )
            if allow_effective:
                return await self._policy_allow(
                    tool_name, proposed, base_summary, note, decision,
                    dedupe_key, tool, execution_key,
                )
            if decision.action == "quorum":
                return await self._quorum(
                    tool_name, proposed, base_summary, note, decision,
                    dedupe_key, tool, execution_key,
                )
            proposal = self._propose(
                tool_name, proposed, (base_summary + note)[:_MAX_SUMMARY], dedupe_key
            )
            if agent.on_propose is not None:
                agent.on_propose(proposal)
            outcome = await self._wait(proposal)
            return await self._finish(tool_name, outcome, tool, execution_key)

        # TripWire fingerprints (tool_name, action): an identical repeat
        # proposal trips loop detection before the gate is consulted again.
        return await self.execution.call_tool(tool_name, impl, action)
