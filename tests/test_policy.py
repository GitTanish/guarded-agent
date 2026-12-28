"""Tier 2: policy engine (allow/deny/quorum), signed policy, audit trail."""

from __future__ import annotations

import asyncio

from guarded_agent import AuditLog, PolicyEngine, Rule, generate_keypair
from test_guarded import approve, make_agent
from tripwire import Limits


def _run(agent, workflow):
    return asyncio.run(agent.run(workflow))


def test_policy_allow_executes_without_human():
    human_calls = []
    engine = PolicyEngine([Rule(name="allow-writes", action="allow", tool="write_file")])
    agent, _gate = make_agent(lambda p: human_calls.append(p), policy=engine)
    seen = []

    async def tool(payload):
        seen.append(payload)

    async def workflow(execution):
        execution.begin_iteration()
        await execution.gated("write_file", {"tool": "write_file", "content": "x"}, tool)

    result = _run(agent, workflow)
    assert result.ok and len(seen) == 1 and human_calls == []
    assert result.approvals[0].actor == "policy:engine"
    assert result.policies[0].action == "allow" and result.policies[0].rule == "allow-writes"


def test_policy_deny_blocks_before_proposal():
    engine = PolicyEngine([Rule(name="no-delete", action="deny", tool="delete_file")])
    agent, gate = make_agent(lambda p: approve(p, gate), policy=engine)
    seen = []

    async def tool(payload):
        seen.append(payload)

    async def workflow(execution):
        execution.begin_iteration()
        await execution.gated("delete_file", {"tool": "delete_file"}, tool)

    result = _run(agent, workflow)
    assert seen == [] and result.approvals == ()
    assert result.execution.error.startswith("PolicyDenied")
    assert gate.pending().requests == []


def test_policy_path_rule_scopes_allow():
    engine = PolicyEngine([
        Rule(name="allow-docs", action="allow", tool="write_file", path="docs/*"),
    ])
    calls = {"human": 0}

    def on_propose(p):
        calls["human"] += 1
        approve(p, gate)

    agent, gate = make_agent(on_propose, policy=engine)
    seen = []

    async def tool(payload):
        seen.append(payload["path"])

    async def workflow(execution):
        execution.begin_iteration()
        await execution.gated("write_file", {"tool": "write_file", "path": "docs/a.md"}, tool)
        execution.begin_iteration()
        await execution.gated("write_file", {"tool": "write_file", "path": "src/b.py"}, tool)

    result = _run(agent, workflow)
    assert result.ok and seen == ["docs/a.md", "src/b.py"]
    assert calls["human"] == 1  # only the non-matching path escalated
    assert [p.action for p in result.policies] == ["allow", "escalate"]


def test_quorum_requires_distinct_approvers():
    engine = PolicyEngine([
        Rule(name="delete-needs-two", action="quorum", tool="delete_file", quorum=2),
    ])
    responders = iter(["alice@corp", "bob@corp"])

    def on_propose(p):
        responder = next(responders)
        gate.approve(p.request.id, responder=responder,
                     expected_digest=p.request.action_digest,
                     idempotency_key=f"q-{p.request.id}-{responder}")

    # quorum=2 needs 2*ttl < timeout: default ttl=30s, timeout=60s is
    # exactly at the boundary, so give this test a larger budget.
    agent, gate = make_agent(on_propose, policy=engine,
                             limits=Limits(timeout_seconds=300.0))
    seen = []

    async def tool(payload):
        seen.append(payload)

    async def workflow(execution):
        execution.begin_iteration()
        await execution.gated("delete_file", {"tool": "delete_file"}, tool)

    result = _run(agent, workflow)
    assert result.ok and len(seen) == 1
    assert [o.actor for o in result.approvals] == ["alice@corp", "bob@corp"]


def test_quorum_same_responder_twice_fails():
    engine = PolicyEngine([
        Rule(name="delete-needs-two", action="quorum", tool="delete_file", quorum=2),
    ])

    def on_propose(p):
        gate.approve(p.request.id, responder="alice@corp",
                     expected_digest=p.request.action_digest,
                     idempotency_key=f"q-{p.request.id}")

    agent, gate = make_agent(on_propose, policy=engine,
                             limits=Limits(timeout_seconds=300.0))
    seen = []

    async def tool(payload):
        seen.append(payload)

    async def workflow(execution):
        execution.begin_iteration()
        await execution.gated("delete_file", {"tool": "delete_file"}, tool)

    result = _run(agent, workflow)
    assert seen == [] and not result.ok
    assert result.execution.error.startswith("QuorumNotMet")


def test_quorum_budget_invariant_rejected_at_run():
    # quorum=3 with ttl=30s needs 90s < timeout; default 60s timeout
    # must refuse to run rather than cancel the 3rd approver mid-flight.
    import pytest

    engine = PolicyEngine([
        Rule(name="needs-three", action="quorum", tool="delete_file", quorum=3),
    ])
    agent, _gate = make_agent(lambda p: None, policy=engine)

    async def workflow(execution):
        execution.begin_iteration()

    with pytest.raises(ValueError, match="quorum rule"):
        _run(agent, workflow)


def test_policy_allow_falls_back_to_human_when_signature_required():
    human_private, human_public = generate_keypair()
    engine = PolicyEngine([Rule(name="allow-writes", action="allow", tool="write_file")])
    seen = []

    def on_propose(p):
        from guarded_agent import approve_signed

        approve_signed(gate, p, human_private, responder="alice@corp",
                       idempotency_key=f"h-{p.request.id}")

    agent, gate = make_agent(
        on_propose, policy=engine, approver_public_key=human_public,
        expected_responder="alice@corp")

    async def tool(payload):
        seen.append(payload)

    async def workflow(execution):
        execution.begin_iteration()
        await execution.gated("write_file", {"tool": "write_file", "content": "x"}, tool)

    result = _run(agent, workflow)
    # Policy allow is not effective without a policy key: human signed it.
    assert result.ok and len(seen) == 1
    assert result.approvals[0].actor == "alice@corp"


def test_signed_policy_allow_executes_without_human():
    policy_private, policy_public = generate_keypair()
    human_calls = []
    engine = PolicyEngine([Rule(name="allow-writes", action="allow", tool="write_file")])
    agent, _gate = make_agent(
        lambda p: human_calls.append(p), policy=engine,
        policy_public_key=policy_public, policy_private_key=policy_private)
    seen = []

    async def tool(payload):
        seen.append(payload)

    async def workflow(execution):
        execution.begin_iteration()
        await execution.gated("write_file", {"tool": "write_file", "content": "x"}, tool)

    result = _run(agent, workflow)
    assert result.ok and len(seen) == 1 and human_calls == []
    assert result.approvals[0].actor == "policy:engine"
    assert (result.approvals[0].reason or "").startswith("sig:")


def test_audit_trail_records_all_layers(tmp_path):
    audit = AuditLog(tmp_path / "audit.db")
    engine = PolicyEngine([Rule(name="allow-writes", action="allow", tool="write_file")])
    agent, gate = make_agent(lambda p: approve(p, gate), policy=engine, audit=audit)

    async def tool(payload):
        return {"ok": True}

    async def workflow(execution):
        execution.begin_iteration()
        await execution.gated("write_file", {"tool": "write_file", "content": "x"}, tool)

    result = _run(agent, workflow)
    assert result.ok
    summary = audit.summary()
    kinds = summary["by_kind"]
    for kind in ("policy", "proposal", "decision", "execution", "run"):
        assert kinds.get(kind, 0) >= 1, summary
    assert "executed" in summary["by_outcome"]
    audit.close()


def test_audit_log_thread_safe(tmp_path):
    # Regression (fr-test): sidecar handler threads record into an
    # AuditLog created in the main thread - sqlite must allow it.
    from concurrent.futures import ThreadPoolExecutor

    audit = AuditLog(tmp_path / "audit.db")
    with ThreadPoolExecutor(max_workers=4) as ex:
        list(ex.map(lambda _i: audit.record("x", outcome="y"), range(20)))
    assert audit.summary()["total"] == 20
    audit.close()
