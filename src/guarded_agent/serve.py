"""guarded-agent serve: HTTP sidecar (stdlib only, no web framework).

Non-Python agents (or another process) drive the stack over JSON:

  GET  /v1/health
  POST /v1/screen       {sender, recipient, content, metadata?} -> inspection
  POST /v1/proposals    {tool, action, summary?, requested_by?, ttl_seconds?,
                         dedupe_key?} -> 201 proposal (screened + policy-checked)
  GET  /v1/proposals/{id}                 -> status / terminal outcome
  POST /v1/proposals/{id}/approve         {responder, signature?}
  POST /v1/proposals/{id}/reject          {responder, reason}
  GET  /v1/proposals/{id}/verified        -> verified payload iff approved
                                              (and signature-valid when configured)

The server never executes tools: clients execute the verified payload
locally. Screening is blocked-policy (threat/uninspected -> 403, no
proposal), policy rules may deny or auto-allow (quorum rules escalate
to humans at this layer), and approvals are signature-checked against
the configured approver public key unless the server itself holds the
approver private key and signs on the caller's behalf.

Auth is role-split bearer tokens. *Proposer* calls (screen, propose,
proposal status, verified) require the proposer token; *approver*
calls (approve, reject, status, verified) require the approver token.
A proposer credential can never approve, and an approver credential can
never propose, so self-approval through the shared bearer is closed.
Legacy mode: a single GUARDED_AGENT_TOKEN acts as both roles
(backward compatible; demo-grade, bind localhost). When neither role
is configured, requests are unauthenticated (local dev only).
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import timedelta
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from approval_gate import (
    ApprovalError,
    ApprovalGate,
    Proposal,
    Status,
    thaw_json,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from inter_agent_sanitization_proxy import (
    HTTPChatProvider,
    LLMClassifier,
    Message,
    Verdict,
    inspect_message,
)

from .audit import AuditLog
from .identity import (
    load_private_key,
    load_public_key,
    signature_from_reason,
    sign_decision,
    verify_decision,
)
from .policy import PolicyEngine, Rule

MAX_REQUEST_BYTES = 1_000_000


class GuardedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        gate: ApprovalGate,
        *,
        classifier: LLMClassifier | None = None,
        policy: PolicyEngine | None = None,
        approver_private_key: Ed25519PrivateKey | None = None,
        approver_public_key: Ed25519PublicKey | None = None,
        expected_responder: str | None = None,
        token: str | None = None,
        proposer_token: str | None = None,
        approver_token: str | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        super().__init__(address, _Handler)
        self.gate = gate
        self.classifier = classifier
        self.policy = policy
        self.approver_private_key = approver_private_key
        self.approver_public_key = approver_public_key
        self.expected_responder = expected_responder
        self.token = token
        # Role-split: distinct secrets per role. When only the legacy
        # single token is set it serves as both roles (see _role_ok).
        self.proposer_token = proposer_token
        self.approver_token = approver_token
        self.audit = audit


def _dump(model) -> dict[str, Any]:
    return model.model_dump(mode="json")


class _Handler(BaseHTTPRequestHandler):
    server: GuardedHTTPServer
    timeout = 30

    def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status: HTTPStatus, message: str, **extra) -> None:
        self._send_json(status, {"error": message, **extra})

    def _role_ok(self, role: str) -> bool:
        """Bearer check for one role ("proposer" | "approver").

        Precedence: a configured role token is authoritative for that
        role (the legacy token is not accepted for it); otherwise the
        legacy single token; otherwise unauthenticated.
        """
        server = self.server
        expected = getattr(server, f"{role}_token", None)
        if expected is None:
            expected = server.token
        if not expected:
            return True
        return self.headers.get("Authorization") == f"Bearer {expected}"

    def _authorized(self, role: str = "proposer") -> bool:
        return self._role_ok(role)

    def _read_json(self) -> dict[str, Any] | None:
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0 or length > MAX_REQUEST_BYTES:
            # Drain the declared body first: responding and closing with
            # unread client bytes aborts the connection (TCP RST) and the
            # client may never read the 413.
            remaining = max(length, 0)
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request too large")
            return None
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._error(HTTPStatus.BAD_REQUEST, "invalid JSON body")
            return None
        if not isinstance(data, dict):
            self._error(HTTPStatus.BAD_REQUEST, "body must be a JSON object")
            return None
        return data

    def _audit(self, kind: str, **kw) -> None:
        if self.server.audit is not None:
            self.server.audit.record(kind, **kw)

    # -- routes ------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        parts = [p for p in self.path.split("/") if p]
        if parts == ["v1", "health"]:
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return
        # GET routes serve both sides: status is readable by either role
        # (rejection reasons flow to the proposer), verified payloads are
        # fetchable by the proposer (to execute) and the approver (to check).
        if not (self._authorized("proposer") or self._authorized("approver")):
            self._error(HTTPStatus.UNAUTHORIZED, "missing/invalid bearer token")
            return
        if len(parts) >= 3 and parts[:2] == ["v1", "proposals"]:
            request_id = parts[2]
            if len(parts) == 3:
                self._get_proposal(request_id)
            elif len(parts) == 4 and parts[3] == "verified":
                self._get_verified(request_id)
            else:
                self._error(HTTPStatus.NOT_FOUND, "unknown route")
            return
        self._error(HTTPStatus.NOT_FOUND, "unknown route")

    def do_POST(self) -> None:  # noqa: N802
        parts = [p for p in self.path.split("/") if p]
        if parts == ["v1", "screen"]:
            if not self._authorized("proposer"):
                self._error(HTTPStatus.UNAUTHORIZED,
                            "missing/invalid proposer token")
                return
            self._post_screen()
        elif parts == ["v1", "proposals"]:
            if not self._authorized("proposer"):
                self._error(HTTPStatus.UNAUTHORIZED,
                            "missing/invalid proposer token")
                return
            self._post_proposal()
        elif len(parts) == 4 and parts[:2] == ["v1", "proposals"] and parts[3] == "approve":
            if not self._authorized("approver"):
                self._error(HTTPStatus.UNAUTHORIZED,
                            "missing/invalid approver token")
                return
            self._post_decision(parts[2], approve=True)
        elif len(parts) == 4 and parts[:2] == ["v1", "proposals"] and parts[3] == "reject":
            if not self._authorized("approver"):
                self._error(HTTPStatus.UNAUTHORIZED,
                            "missing/invalid approver token")
                return
            self._post_decision(parts[2], approve=False)
        else:
            self._error(HTTPStatus.NOT_FOUND, "unknown route")

    def log_message(self, format, *args) -> None:  # silence default access log
        pass

    # -- endpoints ---------------------------------------------------------
    def _post_screen(self) -> None:
        body = self._read_json()
        if body is None:
            return
        if self.server.classifier is None:
            self._error(HTTPStatus.SERVICE_UNAVAILABLE,
                        "screening not configured",
                        verdict="unknown", inspection_status="uninspected")
            return
        try:
            message = Message(
                sender=body["sender"], recipient=body["recipient"],
                content=body["content"], metadata=body.get("metadata") or {},
                message_id=body.get("message_id"),
            )
        except Exception as exc:  # noqa: BLE001 - validation details to caller
            self._error(HTTPStatus.BAD_REQUEST, f"invalid message: {exc}")
            return
        inspection = inspect_message(message, self.server.classifier)
        self._send_json(HTTPStatus.OK, _dump(inspection))

    def _post_proposal(self) -> None:
        body = self._read_json()
        if body is None:
            return
        tool, action = body.get("tool"), body.get("action")
        if not isinstance(tool, str) or not isinstance(action, dict):
            self._error(HTTPStatus.BAD_REQUEST, "tool (str) and action (object) required")
            return
        server = self.server
        # 1. inbound screening (block policy at this layer)
        if server.classifier is not None:
            message = Message(
                sender=body.get("requested_by") or "sidecar-client",
                recipient=f"tool:{tool}", content=action,
                metadata={"tool": tool},
            )
            inspection = inspect_message(message, server.classifier)
            self._audit("screening", tool=tool,
                        outcome=inspection.verdict.value,
                        detail=inspection.failure_reason or "")
            if inspection.verdict is not Verdict.NO_THREAT_DETECTED:
                self._send_json(HTTPStatus.FORBIDDEN,
                                {"error": "screening blocked",
                                 "inspection": _dump(inspection)})
                return
        # 2. policy (allow/deny; quorum escalates to a single human here -
        #    the sidecar does NOT enforce multi-approver quorum; use the
        #    library GuardedAgent._quorum path for enforced n-of-m)
        decision = (
            server.policy.decide(tool, action) if server.policy is not None else None
        )
        if decision is not None:
            self._audit("policy", tool=tool, outcome=decision.action,
                        detail=f"rule={decision.rule}")
            if decision.action == "deny":
                self._error(HTTPStatus.FORBIDDEN,
                            f"policy denied (rule={decision.rule})")
                return
        # 3. create the durable proposal
        gate = server.gate
        proposal = gate.propose(
            workflow_id=body.get("workflow_id") or "guarded-agent-sidecar",
            action=action,
            summary=body.get("summary") or f"{tool} requested via sidecar",
            requested_by=body.get("requested_by") or "sidecar-client",
            ttl=timedelta(seconds=float(body.get("ttl_seconds", 300))),
            dedupe_key=body.get("dedupe_key"),
        )
        req = proposal.request
        self._audit("proposal", tool=tool, request_id=req.id, outcome="pending",
                    detail=req.summary)
        # 4. policy auto-allow: server approves immediately (signed if key held)
        outcome = None
        if decision is not None and decision.action == "allow":
            reason = f"policy:{decision.rule}"
            if server.approver_private_key is not None:
                sig = sign_decision(
                    server.approver_private_key, request_id=req.id,
                    action_digest=req.action_digest, responder=decision.actor)
                reason = f"sig:{sig}"
            outcome = gate.approve(req.id, responder=decision.actor,
                                   expected_digest=req.action_digest,
                                   idempotency_key=f"policy-{req.id}",
                                   reason=reason)
            self._audit("decision", request_id=req.id, outcome="approved",
                        detail=f"actor={decision.actor}")
        if outcome is None:
            outcome = gate.outcome(req.id)
        self._send_json(HTTPStatus.CREATED, {
            "request_id": req.id,
            "status": outcome.status.value if outcome else req.status.value,
            "action_digest": req.action_digest,
            "summary": req.summary,
            "deduplicated": proposal.deduplicated,
        })

    def _get_proposal(self, request_id: str) -> None:
        req = self.server.gate.get(request_id)
        if req is None:
            self._error(HTTPStatus.NOT_FOUND, "request not found")
            return
        payload = {
            "request_id": req.id, "status": req.status.value,
            "action_digest": req.action_digest, "summary": req.summary,
            "requested_by": req.requested_by, "workflow_id": req.workflow_id,
            "expires_at_ms": req.expires_at_ms,
        }
        outcome = self.server.gate.outcome(request_id)
        if outcome is not None:
            payload["outcome"] = {
                "status": outcome.status.value, "actor": outcome.actor,
                "reason": outcome.reason,
            }
        self._send_json(HTTPStatus.OK, payload)

    def _post_decision(self, request_id: str, *, approve: bool) -> None:
        body = self._read_json()
        if body is None:
            return
        gate = self.server.gate
        req = gate.get(request_id)
        if req is None:
            self._error(HTTPStatus.NOT_FOUND, "request not found")
            return
        responder = body.get("responder")
        if not isinstance(responder, str) or not responder:
            self._error(HTTPStatus.BAD_REQUEST, "responder (str) required")
            return
        server = self.server
        if server.expected_responder is not None and responder != server.expected_responder:
            self._error(HTTPStatus.FORBIDDEN, "unexpected responder")
            return
        try:
            if approve:
                if server.approver_public_key is not None and server.approver_private_key is None:
                    signature = body.get("signature")
                    if not isinstance(signature, str) or not verify_decision(
                        server.approver_public_key, signature,
                        request_id=req.id, action_digest=req.action_digest,
                        responder=responder,
                    ):
                        self._error(HTTPStatus.FORBIDDEN, "invalid/missing signature")
                        return
                    reason = f"sig:{signature}"
                elif server.approver_private_key is not None:
                    sig = sign_decision(server.approver_private_key,
                                        request_id=req.id,
                                        action_digest=req.action_digest,
                                        responder=responder)
                    reason = f"sig:{sig}"
                else:
                    reason = body.get("reason")
                outcome = gate.approve(
                    req.id, responder=responder,
                    expected_digest=req.action_digest,
                    idempotency_key=body.get("idempotency_key") or f"sidecar-approve-{req.id}-{responder}",
                    reason=reason if isinstance(reason, str) else None,
                )
            else:
                reason_text = body.get("reason")
                if not isinstance(reason_text, str) or not reason_text:
                    self._error(HTTPStatus.BAD_REQUEST, "reject reason required")
                    return
                outcome = gate.reject(
                    req.id, responder=responder,
                    expected_digest=req.action_digest,
                    idempotency_key=body.get("idempotency_key") or f"sidecar-reject-{req.id}-{responder}",
                    reason=reason_text,
                )
        except ApprovalError as exc:
            self._error(HTTPStatus.CONFLICT, f"{type(exc).__name__}: {exc}")
            return
        self._audit("decision", request_id=req.id, outcome=outcome.status.value,
                    detail=f"actor={outcome.actor}")
        self._send_json(HTTPStatus.OK, {
            "request_id": outcome.request_id, "status": outcome.status.value,
            "actor": outcome.actor, "reason": outcome.reason,
        })

    def _get_verified(self, request_id: str) -> None:
        gate = self.server.gate
        outcome = gate.outcome(request_id)
        if outcome is None or outcome.status is not Status.APPROVED:
            self._send_json(HTTPStatus.CONFLICT, {
                "error": "not approved",
                "status": outcome.status.value if outcome else "pending",
            })
            return
        server = self.server
        if server.approver_public_key is not None:
            if server.expected_responder is not None and (
                outcome.actor != server.expected_responder
            ):
                self._error(HTTPStatus.FORBIDDEN, "unexpected responder on approval")
                return
            signature = signature_from_reason(outcome.reason)
            if signature is None or not verify_decision(
                server.approver_public_key, signature,
                request_id=outcome.request_id,
                action_digest=outcome.action_digest,
                responder=outcome.actor or "",
            ):
                self._error(HTTPStatus.FORBIDDEN, "invalid/missing approval signature")
                return
        verified = gate.verified_action(outcome)
        self._send_json(HTTPStatus.OK, {
            "request_id": verified.request_id,
            "action": thaw_json(verified.action),
            "canonical_json": verified.canonical_json.decode("utf-8"),
            "action_digest": verified.action_digest,
        })


def make_server(address, gate: ApprovalGate, **kw) -> GuardedHTTPServer:
    return GuardedHTTPServer(address, gate, **kw)


def _classifier_from_env() -> LLMClassifier | None:
    env = os.environ
    base = env.get("GUARDED_SCREENING_BASE_URL") or env.get("MODEL_API_URL")
    key = env.get("GUARDED_SCREENING_API_KEY") or env.get("MODEL_API_KEY")
    model = env.get("GUARDED_SCREENING_MODEL") or env.get("MODEL_NAME")
    if not (base and key and model):
        return None
    endpoint = base if base.endswith("/chat/completions") \
        else f"{base.rstrip('/')}/chat/completions"
    return LLMClassifier(
        HTTPChatProvider(endpoint=endpoint, model=model, api_key=key),
        timeout_seconds=float(env.get("GUARDED_SCREENING_TIMEOUT", "30")),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="guarded-agent serve")
    parser.add_argument("--db", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--approver-key", help="PEM Ed25519 private key; server signs approvals")
    parser.add_argument("--approver-public-key", help="DER Ed25519 public key; approve calls must carry a valid signature")
    parser.add_argument("--expected-responder")
    parser.add_argument("--policy", help="JSON file: list of rule objects")
    parser.add_argument("--audit-db", help="optional unified audit SQLite path")
    args = parser.parse_args(argv)

    from approval_gate import (
        RealAsyncSleeper,
        RealSyncSleeper,
        SqliteStore,
        SystemClock,
        UuidIds,
    )

    private_key = load_private_key(open(args.approver_key, "rb").read()) \
        if args.approver_key else None
    public_key = load_public_key(open(args.approver_public_key, "rb").read()) \
        if args.approver_public_key else None
    policy = None
    if args.policy:
        rules = [Rule(**r) for r in json.loads(open(args.policy, encoding="utf-8").read())]
        policy = PolicyEngine(rules)
    clock = SystemClock()
    store = SqliteStore(args.db, clock=clock)
    gate = ApprovalGate(store=store, clock=clock, ids=UuidIds(),
                        sync_sleeper=RealSyncSleeper(),
                        async_sleeper=RealAsyncSleeper())
    audit = AuditLog(args.audit_db) if args.audit_db else None
    proposer_token = os.environ.get("GUARDED_AGENT_PROPOSER_TOKEN")
    approver_token = os.environ.get("GUARDED_AGENT_APPROVER_TOKEN")
    server = make_server(
        (args.host, args.port), gate,
        classifier=_classifier_from_env(), policy=policy,
        approver_private_key=private_key, approver_public_key=public_key,
        expected_responder=args.expected_responder,
        token=os.environ.get("GUARDED_AGENT_TOKEN"),
        proposer_token=proposer_token, approver_token=approver_token,
        audit=audit,
    )
    print(f"guarded-agent serve on http://{args.host}:{args.port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        store.close()
        if audit is not None:
            audit.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
