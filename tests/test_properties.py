"""Hypothesis property tests: gated execution matches a simple oracle.

For random action sequences and approve/reject/never decisions, the
executed payloads and approval outcomes must equal the oracle model of
TripWire's check ordering (budget -> repeat -> propose), and no payload
may execute without approval. Fake clock only; no wall-clock waits.
"""

from __future__ import annotations

import asyncio
import json
from datetime import timedelta

from hypothesis import settings
from hypothesis import strategies as st

from test_guarded import approve, make_agent, reject

POOL = [
    {"tool": "write_file", "content": "alpha"},
    {"tool": "write_file", "content": "beta"},
    {"tool": "delete_file", "content": "alpha"},
]
DECISIONS = ["approve", "reject", "never"]
pairs = st.lists(
    st.tuples(st.sampled_from(POOL), st.sampled_from(DECISIONS)),
    max_size=6,
)


def oracle(actions, decisions):
    executed, statuses = [], []
    last, consec = None, 0
    for action, decision in zip(actions, decisions):
        fp = json.dumps(action, sort_keys=True)
        consec = consec + 1 if fp == last else 1
        last = fp
        if consec >= 3:
            return executed, statuses
        if decision == "approve":
            statuses.append("approved")
            executed.append(action)
        elif decision == "reject":
            statuses.append("rejected")
            return executed, statuses
        else:
            statuses.append("expired")
            return executed, statuses
    return executed, statuses


from hypothesis import given


@given(pairs)
@settings(max_examples=60, deadline=None)
def test_gated_sequences_match_oracle(seq):
    actions = [a for a, _ in seq]
    decisions = [d for _, d in seq]
    pointer = {"n": 0}

    holder: dict = {}

    def policy(p):
        gate = holder["gate"]
        decision = decisions[pointer["n"]]
        pointer["n"] += 1
        if decision == "approve":
            approve(p, gate)
        elif decision == "reject":
            reject(p, gate)
        # never: leave pending; FakeAsyncSleeper advances past the TTL

    agent, gate = make_agent(policy, ttl=timedelta(seconds=2))
    holder["gate"] = gate
    executed = []

    async def tool(payload):
        executed.append(dict(payload))

    async def workflow(execution):
        for action in actions:
            execution.begin_iteration()
            await execution.gated("write_file", action, tool)

    result = asyncio.run(agent.run(workflow))
    exp_executed, exp_statuses = oracle(actions, decisions)
    got_statuses = [o.status.value for o in result.approvals]
    assert executed == exp_executed, (seq, executed, exp_executed)
    assert got_statuses == exp_statuses, (seq, got_statuses, exp_statuses)
    # Core invariant, independent of the oracle:
    assert len(executed) <= got_statuses.count("approved")
