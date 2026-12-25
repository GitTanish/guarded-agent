"""Guarded agent execution: TripWire limits + human approval per tool call."""

from .audit import AuditLog
from .client import (
    ApprovalRejected,
    Client,
    ClientHTTPError,
    Proposal,
    Screening,
    Verified,
)
from .guarded import (
    ApprovalDenied,
    GuardedAgent,
    GuardedExecution,
    GuardedResult,
    ScreeningBlocked,
    UnverifiedApproval,
)
from .policy import PolicyDecision, PolicyDenied, PolicyEngine, QuorumNotMet, Rule
from .identity import (
    approve_signed,
    generate_keypair,
    load_private_key,
    load_public_key,
    private_key_bytes,
    public_key_bytes,
    sign_decision,
    signature_from_reason,
    verify_decision,
)
from .outbox import Outbox, current_execution_key

__all__ = [
    "ApprovalDenied",
    "ApprovalRejected",
    "AuditLog",
    "Client",
    "ClientHTTPError",
    "Proposal",
    "Screening",
    "Verified",
    "GuardedAgent",
    "GuardedExecution",
    "GuardedResult",
    "Outbox",
    "PolicyDecision",
    "PolicyDenied",
    "PolicyEngine",
    "QuorumNotMet",
    "Rule",
    "ScreeningBlocked",
    "UnverifiedApproval",
    "approve_signed",
    "current_execution_key",
    "generate_keypair",
    "load_private_key",
    "load_public_key",
    "private_key_bytes",
    "public_key_bytes",
    "sign_decision",
    "signature_from_reason",
    "verify_decision",
]
