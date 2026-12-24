"""Approval console wiring: a small stdin/stdout console over a gate DB.

The human runs this in a terminal (possibly another process/machine
than the agent) against the same SQLite gate store:

    guarded-agent console --db approvals.db --as alice@corp

Commands: list | show <ref> | approve <ref> | reject <ref> <reason> | quit
<ref> is a list index (from the last `list`), an ID prefix, or a full ID.
With --signing-key, approvals are Ed25519-signed (see identity.py) so
agents configured with the matching public key accept only these.
Identity is asserted by --as, not authenticated (demo-grade, like the
gate's own CLI): put it behind your authenticated session in prod.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Iterable

from approval_gate import (
    ApprovalGate,
    Proposal,
    RealAsyncSleeper,
    RealSyncSleeper,
    SqliteStore,
    Status,
    SystemClock,
    UuidIds,
    thaw_json,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .audit import AuditLog
from .identity import approve_signed

try:
    from approval_gate.presentation import format_utc, one_line
except Exception:  # pragma: no cover - older gate without presentation
    def one_line(text: str) -> str:  # type: ignore[no-redef]
        return " ".join(str(text).split())[:200]

    def format_utc(ms) -> str:  # type: ignore[no-redef]
        return str(ms)


def run_console(
    gate: ApprovalGate,
    *,
    responder: str,
    lines: Iterable[str],
    emit: Callable[[str], None],
    signing_key: Ed25519PrivateKey | None = None,
    audit: AuditLog | None = None,
) -> list[str]:
    out: list[str] = []

    def say(text: str) -> None:
        out.append(text)
        emit(text)

    pending: list = []

    def refresh_pending() -> list:
        nonlocal pending
        pending = list(gate.pending().requests)
        return pending

    def resolve(ref: str):
        if ref.isdigit():
            idx = int(ref) - 1
            if not (0 <= idx < len(pending)):
                refresh_pending()
            if 0 <= idx < len(pending):
                return pending[idx]
            say(f"error: no pending request #{ref} (run `list` first)")
            return None
        matches = [r for r in pending if r.id.startswith(ref)]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            say(f"error: ambiguous ref {ref!r}, be more specific")
            return None
        request = gate.get(ref)
        if request is not None:
            return request
        say(f"error: unknown request ref {ref!r}")
        return None

    say(f"Approval Console -- approver: {responder}")
    say("Commands: list | show <ref> | approve <ref> | reject <ref> <reason> | quit")
    for raw in lines:
        parts = raw.strip().split()
        if not parts:
            continue
        cmd, rest = parts[0].lower(), parts[1:]
        if cmd in ("quit", "exit", "q"):
            break
        if cmd == "help":
            say("list | show <ref> | approve <ref> | reject <ref> <reason> | quit")
            continue
        if cmd == "list":
            refresh_pending()
            if not pending:
                say("no pending approvals")
            for i, r in enumerate(pending, 1):
                say(f"{i}. {r.id[:8]}  {one_line(r.summary)[:80]}  "
                    f"digest={r.action_digest[:8]} expires={format_utc(r.expires_at_ms)}")
            continue
        if cmd == "show":
            if not rest:
                say("error: usage: show <ref>")
                continue
            r = resolve(rest[0])
            if r is None:
                continue
            say(f"id: {r.id}")
            say(f"summary: {one_line(r.summary)}")
            say(f"requested_by: {r.requested_by} workflow={r.workflow_id}")
            say(f"status: {r.status.value} digest={r.action_digest}")
            say(f"action: {one_line(str(thaw_json(r.action)))[:400]}")
            continue
        if cmd == "approve":
            if not rest:
                say("error: usage: approve <ref>")
                continue
            r = resolve(rest[0])
            if r is None:
                continue
            try:
                if signing_key is not None:
                    outcome = approve_signed(
                        gate, Proposal(request=r, deduplicated=False), signing_key,
                        responder=responder,
                        idempotency_key=f"console-{r.id}-{responder}")
                else:
                    outcome = gate.approve(
                        r.id, responder=responder,
                        expected_digest=r.action_digest,
                        idempotency_key=f"console-{r.id}-{responder}")
                say(f"approved {r.id} (status={outcome.status.value})")
                if audit is not None:
                    audit.record("decision", request_id=r.id,
                                 outcome=outcome.status.value,
                                 detail=f"actor={responder} via console")
                refresh_pending()
            except Exception as exc:  # noqa: BLE001 - console reports, keeps running
                say(f"error: approve failed: {type(exc).__name__}: {exc}")
            continue
        if cmd == "reject":
            if len(rest) < 2:
                say("error: usage: reject <ref> <reason>")
                continue
            r = resolve(rest[0])
            if r is None:
                continue
            try:
                outcome = gate.reject(
                    r.id, responder=responder,
                    expected_digest=r.action_digest,
                    idempotency_key=f"console-reject-{r.id}-{responder}",
                    reason=" ".join(rest[1:]))
                say(f"rejected {r.id} (status={outcome.status.value})")
                if audit is not None:
                    audit.record("decision", request_id=r.id,
                                 outcome=outcome.status.value,
                                 detail=f"actor={responder} via console")
                refresh_pending()
            except Exception as exc:  # noqa: BLE001
                say(f"error: reject failed: {type(exc).__name__}: {exc}")
            continue
        say(f"error: unknown command {cmd!r} (try `help`)")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="guarded-agent console")
    parser.add_argument("--db", required=True, help="path to the gate SQLite DB")
    parser.add_argument("--as", dest="responder", required=True,
                        help="approver identity recorded on decisions")
    parser.add_argument("--signing-key", help="PEM Ed25519 private key file; "
                        "approvals are signed when set")
    parser.add_argument("--audit-db", help="optional unified audit SQLite path; "
                        "console decisions are recorded there")
    args = parser.parse_args(argv)
    signing_key = None
    if args.signing_key:
        from .identity import load_private_key

        signing_key = load_private_key(open(args.signing_key, "rb").read())
    clock = SystemClock()
    store = SqliteStore(args.db, clock=clock)
    gate = ApprovalGate(store=store, clock=clock, ids=UuidIds(),
                        sync_sleeper=RealSyncSleeper(),
                        async_sleeper=RealAsyncSleeper())
    audit = AuditLog(args.audit_db) if args.audit_db else None
    try:
        run_console(gate, responder=args.responder, lines=sys.stdin,
                    emit=print, signing_key=signing_key, audit=audit)
    finally:
        store.close()
        if audit is not None:
            audit.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
