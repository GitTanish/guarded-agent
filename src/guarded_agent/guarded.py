"""Compose TripWire and the Async Human Approval Gate.

TripWire bounds the workflow (iterations, tool calls, time, repeats).
The Approval Gate authorizes each gated tool call: the exact payload is
proposed durably, a human approves or rejects it, and the tool runs only
on the verified stored bytes. Neither library is modified.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, TypeVar

from approval_gate import ApprovalGate, Outcome, Proposal, Status, thaw_json
from tripwire import ExecutionResult, Limits, Tripwire

T = TypeVar("T")
Tool = Callable[[dict[str, Any]], Awaitable[T]]
Workflow = Callable[["GuardedExecution"], Awaitable[Any]]
OnPropose = Callable[[Proposal], None]


class ApprovalDenied(Exception):
    """Raised inside the workflow when a gated action is not approved."""

    def __init__(self, outcome: Outcome) -> None:
        self.outcome = outcome
        super().__init__(
            f"approval {outcome.status.value} for request {outcome.request_id}"
        )


@dataclass(frozen=True)
class GuardedResult:
    execution: ExecutionResult
    approvals: tuple[Outcome, ...]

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

        async def wrapped(execution) -> None:
            await workflow(GuardedExecution(execution, self, approvals))

        result = await self._tripwire.execute(wrapped)
        return GuardedResult(execution=result, approvals=tuple(approvals))


class GuardedExecution:
    """TripWire execution plus gated tool calls. Delegates everything else."""

    def __init__(self, execution, agent: GuardedAgent, approvals: list[Outcome]) -> None:
        self.execution = execution
        self._agent = agent
        self._approvals = approvals

    def begin_iteration(self) -> None:
        self.execution.begin_iteration()

    async def gated(
        self,
        tool_name: str,
        action: Mapping[str, Any],
        tool: Tool[T],
        *,
        summary: str | None = None,
        dedupe_key: str | None = None,
    ) -> T:
        agent = self._agent

        async def impl(proposed: Mapping[str, Any]) -> T:
            proposal = agent.gate.propose(
                workflow_id=agent.workflow_id,
                action=proposed,
                summary=summary or f"{tool_name} requested by agent",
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
            verified = agent.gate.verified_action(outcome)
            # The tool gets the verified stored payload, never the
            # caller-owned dict that was proposed.
            return await tool(thaw_json(verified.action))

        # TripWire fingerprints (tool_name, action): an identical repeat
        # proposal trips loop detection before the gate is consulted again.
        return await self.execution.call_tool(tool_name, impl, action)
