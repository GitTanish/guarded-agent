"""Dogfood demo: a simulated agent doing real file ops through the composite.

Three runs, each against the real SqliteStore gate:
  1. approved write   -> file written
  2. rejected delete  -> sentinel file survives
  3. repeated action  -> TripWire trips loop detection; tool ran twice only

Run from the guarded-agent/ directory:
    python -m examples.demo        (with PYTHONPATH set, see README)
"""

from __future__ import annotations

import asyncio
import threading
import time
from datetime import timedelta
from pathlib import Path

from approval_gate import (
    ApprovalGate,
    RealAsyncSleeper,
    RealSyncSleeper,
    SqliteStore,
    Status,
    SystemClock,
    UuidIds,
)
from guarded_agent import GuardedAgent
from tripwire import Limits

ROOT = Path(__file__).resolve().parent.parent
SANDBOX = ROOT / "demo-sandbox"
DB = ROOT / "demo-approvals.db"


def make_gate() -> ApprovalGate:
    clock = SystemClock()
    return ApprovalGate(
        store=SqliteStore(DB, clock=clock),
        clock=clock,
        ids=UuidIds(),
        sync_sleeper=RealSyncSleeper(),
        async_sleeper=RealAsyncSleeper(),
        poll_interval=0.1,
    )


def decide_later(gate: ApprovalGate, proposal, approve: bool) -> None:
    def decide() -> None:
        time.sleep(0.2)
        fn = gate.approve if approve else gate.reject
        fn(
            proposal.request.id,
            responder="demo-human@test",
            expected_digest=proposal.request.action_digest,
            idempotency_key=f"demo-{'approve' if approve else 'reject'}-{proposal.request.id}",
        )
        print(f"  human {'approved' if approve else 'rejected'} {proposal.request.id}")

    threading.Thread(target=decide, daemon=True).start()


async def write_file(payload: dict) -> None:
    path = SANDBOX / payload["path"]
    path.write_text(payload["content"], encoding="utf-8")
    print(f"  TOOL write_file -> {path} ({len(payload['content'])} chars)")


async def delete_file(payload: dict) -> None:
    (SANDBOX / payload["path"]).unlink(missing_ok=True)
    print(f"  TOOL delete_file -> {payload['path']}")


def report(label: str, result) -> None:
    approvals = ", ".join(o.status.value for o in result.approvals) or "none"
    print(
        f"[{label}] execution={result.execution.status.value}/{result.execution.reason.value} "
        f"approvals=[{approvals}] tool_calls={result.execution.tool_calls}"
    )


async def main() -> int:
    SANDBOX.mkdir(exist_ok=True)
    DB.unlink(missing_ok=True)
    sentinel = SANDBOX / "keep-me.txt"
    sentinel.write_text("do not delete", encoding="utf-8")
    gate = make_gate()

    # 1. Approved write.
    agent = GuardedAgent(
        gate=gate,
        limits=Limits(timeout_seconds=30.0),
        approval_ttl=timedelta(seconds=10),
        on_propose=lambda p: decide_later(gate, p, approve=True),
    )

    async def wf_write(execution):
        execution.begin_iteration()
        await execution.gated(
            "write_file",
            {"tool": "write_file", "path": "hello.txt", "content": "approved by a human"},
            write_file,
        )

    result = await agent.run(wf_write)
    report("approved write", result)
    assert result.ok and (SANDBOX / "hello.txt").exists()

    # 2. Rejected delete: workflow fails, file survives.
    agent = GuardedAgent(
        gate=gate,
        limits=Limits(timeout_seconds=30.0),
        approval_ttl=timedelta(seconds=10),
        on_propose=lambda p: decide_later(gate, p, approve=False),
    )

    async def wf_delete(execution):
        execution.begin_iteration()
        await execution.gated(
            "delete_file", {"tool": "delete_file", "path": "keep-me.txt"}, delete_file
        )

    result = await agent.run(wf_delete)
    report("rejected delete", result)
    assert not result.ok and sentinel.exists()
    assert result.approvals[0].status is Status.REJECTED

    # 3. Same approved action in a loop: TripWire stops the third repeat.
    agent = GuardedAgent(
        gate=gate,
        limits=Limits(timeout_seconds=30.0),
        approval_ttl=timedelta(seconds=10),
        on_propose=lambda p: decide_later(gate, p, approve=True),
    )

    async def wf_loop(execution):
        for _ in range(5):
            execution.begin_iteration()
            await execution.gated(
                "write_file",
                {"tool": "write_file", "path": "hello.txt", "content": "approved by a human"},
                write_file,
            )

    result = await agent.run(wf_loop)
    report("looping write", result)
    assert result.execution.reason.value == "loop_detected"
    assert result.execution.tool_calls == 2

    print("demo-sandbox:", sorted(p.name for p in SANDBOX.iterdir()))
    print("all demo assertions passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
