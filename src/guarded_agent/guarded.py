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

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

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

from .identity import signature_from_reason, verify_decision
from .outbox import Outbox, _execution_key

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
        approvals: list[Outcome] = []
        inspections: list[InspectionResult] = []

        async def wrapped(execution) -> None:
            await workflow(
                GuardedExecution(execution, self, approvals, inspections)
            )

        result = await self._tripwire.execute(wrapped)
        return GuardedResult(
            execution=result,
            approvals=tuple(approvals),
            inspections=tuple(inspections),
        )


class GuardedExecution:
    """TripWire execution plus gated tool calls. Delegates everything else."""

    def __init__(
        self,
        execution,
        agent: GuardedAgent,
        approvals: list[Outcome],
        inspections: list[InspectionResult] | None = None,
    ) -> None:
        self.execution = execution
        self._agent = agent
        self._approvals = approvals
        self._inspections = inspections if inspections is not None else []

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

    def _verify_approval(self, outcome: Outcome) -> None:
        agent = self._agent
        if agent.approver_public_key is None:
            return
        if agent.expected_responder is not None and (
            outcome.actor != agent.expected_responder
        ):
            raise UnverifiedApproval(
                f"responder {outcome.actor!r} != expected "
                f"{agent.expected_responder!r} for request {outcome.request_id}"
            )
        signature = signature_from_reason(outcome.reason)
        if signature is None or not verify_decision(
            agent.approver_public_key,
            signature,
            request_id=outcome.request_id,
            action_digest=outcome.action_digest,
            responder=outcome.actor or "",
        ):
            raise UnverifiedApproval(
                f"missing/invalid approval signature for request {outcome.request_id}"
            )

    async def _execute(self, tool_name, tool, verified, execution_key):
        # The tool gets the verified stored payload, never the
        # caller-owned dict that was proposed.
        payload = thaw_json(verified.action)
        agent = self._agent
        if agent.outbox is None:
            return await tool(payload)
        key = execution_key or verified.action_digest
        existing = agent.outbox.get(key)
        if existing is not None and existing["status"] == "executed":
            return (
                json.loads(existing["result_json"])
                if existing["result_json"] is not None
                else None
            )
        agent.outbox.begin(key, tool_name, verified.action_digest)
        token = _execution_key.set(key)
        try:
            result = await tool(payload)
        except Exception as exc:
            agent.outbox.mark_failed(key, f"{type(exc).__name__}: {exc}")
            raise
        finally:
            _execution_key.reset(token)
        agent.outbox.mark_executed(key, result)
        return result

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
            proposal = agent.gate.propose(
                workflow_id=agent.workflow_id,
                action=proposed,
                summary=(
                    (summary or f"{tool_name} requested by agent") + note
                )[:_MAX_SUMMARY],
                requested_by=agent.requested_by,
                ttl=agent.approval_ttl,
                dedupe_key=dedupe_key,
            )
            if agent.on_propose is not None:
                agent.on_propose(proposal)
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
            if outcome.status is not Status.APPROVED:
                raise ApprovalDenied(outcome)
            self._verify_approval(outcome)
            verified = agent.gate.verified_action(outcome)
            return await self._execute(tool_name, tool, verified, execution_key)

        # TripWire fingerprints (tool_name, action): an identical repeat
        # proposal trips loop detection before the gate is consulted again.
        return await self.execution.call_tool(tool_name, impl, action)
