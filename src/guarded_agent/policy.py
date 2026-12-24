"""Policy engine: rule-based allow / deny / quorum before the human.

Rules are evaluated in order; first match wins. No match means escalate
to the normal human approval flow. Matching is deliberately small:
tool-name glob, optional `path` glob (on the action's `path` field),
optional case-insensitive substring over the serialized action.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass
from typing import Any, Literal, Mapping

RuleAction = Literal["allow", "deny", "quorum"]
DecisionAction = Literal["allow", "deny", "escalate", "quorum"]


@dataclass(frozen=True)
class Rule:
    name: str
    action: RuleAction
    tool: str = "*"
    path: str | None = None
    contains: str | None = None
    quorum: int = 2
    actor: str = "policy:engine"

    def matches(self, tool_name: str, action: Mapping[str, Any]) -> bool:
        if not fnmatch.fnmatchcase(tool_name, self.tool):
            return False
        if self.path is not None:
            value = action.get("path")
            if not isinstance(value, str) or not fnmatch.fnmatchcase(value, self.path):
                return False
        if self.contains is not None:
            haystack = json.dumps(action, ensure_ascii=False, default=str).lower()
            if self.contains.lower() not in haystack:
                return False
        return True


@dataclass(frozen=True)
class PolicyDecision:
    action: DecisionAction
    rule: str | None = None
    quorum: int = 1
    actor: str = "policy:engine"
    reason: str = ""


class PolicyDenied(Exception):
    """Raised when a policy rule denies a gated action pre-proposal."""

    def __init__(self, decision: PolicyDecision) -> None:
        self.decision = decision
        super().__init__(f"policy deny rule={decision.rule} ({decision.reason})")


class QuorumNotMet(Exception):
    """Raised when quorum approvals are missing or not from distinct actors."""

    def __init__(self, outcomes, required: int) -> None:
        self.outcomes = tuple(outcomes)
        self.required = required
        actors = [o.actor for o in self.outcomes]
        super().__init__(
            f"quorum not met: required {required} distinct approvers, got {actors}"
        )


class PolicyEngine:
    def __init__(self, rules: list[Rule] | tuple[Rule, ...]) -> None:
        self._rules = tuple(rules)

    @property
    def rules(self) -> tuple[Rule, ...]:
        return self._rules

    def decide(self, tool_name: str, action: Mapping[str, Any]) -> PolicyDecision:
        for rule in self._rules:
            if rule.matches(tool_name, action):
                return PolicyDecision(
                    action=rule.action,
                    rule=rule.name,
                    quorum=rule.quorum if rule.action == "quorum" else 1,
                    actor=rule.actor,
                    reason=f"matched rule {rule.name}",
                )
        return PolicyDecision(
            action="escalate", reason="no rule matched; human decision required"
        )
