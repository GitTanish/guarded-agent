"""Signed approval identity (Ed25519).

The Approval Gate treats `responder` as an opaque string, so any process
that can reach the gate can approve its own actions. Signing closes that
hole at the composite layer: the approver signs
(request_id, action_digest, responder) with a private key; the agent
verifies with the public key before executing. The signature travels in
the gate decision's `reason` (`sig:<base64>`), so it is durable,
cross-process, and part of the audit trail - the gate is unmodified.

Verification binds the outcome's own actor and digest, so a signature
cannot be replayed across requests, payloads, or responder identities.
"""

from __future__ import annotations

import base64
import binascii

from approval_gate import ApprovalGate, Outcome, Proposal
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_PREFIX = "guarded-agent-decision:v1"


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    private = Ed25519PrivateKey.generate()
    return private, private.public_key()


def public_key_bytes(public: Ed25519PublicKey) -> bytes:
    return public.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_public_key(data: bytes) -> Ed25519PublicKey:
    key = serialization.load_der_public_key(data)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("expected an Ed25519 public key")
    return key


def private_key_bytes(private: Ed25519PrivateKey) -> bytes:
    return private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def load_private_key(pem: bytes) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("expected an Ed25519 private key")
    return key


def _payload(request_id: str, action_digest: str, responder: str) -> bytes:
    return "\n".join([_PREFIX, request_id, action_digest, responder]).encode()


def sign_decision(
    private: Ed25519PrivateKey, *, request_id: str, action_digest: str, responder: str
) -> str:
    sig = private.sign(_payload(request_id, action_digest, responder))
    return base64.b64encode(sig).decode("ascii")


def verify_decision(
    public: Ed25519PublicKey,
    signature_b64: str,
    *,
    request_id: str,
    action_digest: str,
    responder: str,
) -> bool:
    try:
        sig = base64.b64decode(signature_b64, validate=True)
        public.verify(sig, _payload(request_id, action_digest, responder))
        return True
    except (InvalidSignature, binascii.Error, ValueError):
        return False


def signature_from_reason(reason: str | None) -> str | None:
    if reason is None:
        return None
    reason = reason.strip()
    return reason[4:] if reason.startswith("sig:") else None


def approve_signed(
    gate: ApprovalGate,
    proposal: Proposal,
    private: Ed25519PrivateKey,
    *,
    responder: str,
    idempotency_key: str,
) -> Outcome:
    """Approve a proposal with a signature the agent can verify."""
    request = proposal.request
    signature = sign_decision(
        private,
        request_id=request.id,
        action_digest=request.action_digest,
        responder=responder,
    )
    return gate.approve(
        request.id,
        responder=responder,
        expected_digest=request.action_digest,
        idempotency_key=idempotency_key,
        reason=f"sig:{signature}",
    )
