"""Guarded agent execution: TripWire limits + human approval per tool call."""

from .guarded import (
    ApprovalDenied,
    GuardedAgent,
    GuardedExecution,
    GuardedResult,
    ScreeningBlocked,
    UnverifiedApproval,
)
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
    "GuardedAgent",
    "GuardedExecution",
    "GuardedResult",
    "Outbox",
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
