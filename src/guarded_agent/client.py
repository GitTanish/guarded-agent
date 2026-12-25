"""Async HTTP client for the guarded-agent sidecar (`guarded-agent serve`).

Mirrors the Go client (guarded-agent-go): propose -> (human approves) ->
verified payload, executed locally by the caller. The server never
executes tools.

Rejection reasons are surfaced: `wait_verified` raises
`ApprovalRejected` carrying the approver's recorded reason. A client
that drops the reason retries blindly — the semantic-retry loop seen
in live testing (docs/fr-test-2026-12-24.md).

Auth is role-split: `proposer_token` for screen/propose/status/verified,
`approver_token` for approve/reject. Passing only `proposer_token` (or
the legacy `token`) leaves approve/reject unauthenticated on the server
side unless the server is configured with an approver token; the client
sends whichever token matches the call.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


class ClientHTTPError(Exception):
    """Non-2xx response from the sidecar."""

    def __init__(self, status: int, body: str) -> None:
        self.status = status
        self.body = body
        super().__init__(f"guarded-agent: HTTP {status}: {body[:300]}")


class ApprovalRejected(Exception):
    """Terminal non-approved outcome; `reason` is the approver's note."""

    def __init__(self, request_id: str, status: str, reason: str = "") -> None:
        self.request_id = request_id
        self.status = status
        self.reason = reason
        suffix = f": {reason}" if reason else ""
        super().__init__(
            f"guarded-agent: proposal {request_id} ended {status}{suffix}")


@dataclass(frozen=True)
class Proposal:
    request_id: str
    status: str
    action_digest: str
    summary: str = ""
    deduplicated: bool = False


@dataclass(frozen=True)
class Verified:
    request_id: str
    action: dict[str, Any]
    canonical_json: str
    action_digest: str


@dataclass(frozen=True)
class Screening:
    verdict: str
    inspection_status: str
    primary_category: str | None = None
    primary_severity: str | None = None
    primary_reason: str | None = None


class Client:
    """Talks to one sidecar instance. `token` is the legacy single token
    (both roles); prefer the split pair when the server is configured
    with per-role tokens."""

    def __init__(
        self,
        base_url: str,
        *,
        proposer_token: str | None = None,
        approver_token: str | None = None,
        token: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.proposer_token = proposer_token or token
        self.approver_token = approver_token or token
        self.timeout = timeout

    # -- transport --------------------------------------------------------
    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None,
        *,
        role: str,
    ) -> tuple[int, dict[str, Any]]:
        data = json.dumps(body).encode() if body is not None else None
        token = (self.approver_token if role == "approver"
                 else self.proposer_token)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=data, method=method,
            headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode() or "{}"
                return resp.status, json.loads(raw)
        except urllib.error.HTTPError as exc:
            raise ClientHTTPError(exc.code, exc.read().decode()) from exc

    # -- API --------------------------------------------------------------
    def health(self) -> bool:
        status, _ = self._request("GET", "/v1/health", None, role="proposer")
        return status == 200

    def screen(self, sender: str, recipient: str, content: Any) -> Screening:
        _status, body = self._request(
            "POST", "/v1/screen",
            {"sender": sender, "recipient": recipient, "content": content},
            role="proposer")
        primary = body.get("primary_finding") or {}
        return Screening(
            verdict=body.get("verdict", ""),
            inspection_status=body.get("inspection_status", ""),
            primary_category=primary.get("category"),
            primary_severity=primary.get("severity"),
            primary_reason=primary.get("reason"),
        )

    def propose(
        self,
        tool: str,
        action: dict[str, Any],
        *,
        summary: str = "",
        requested_by: str = "sidecar-client",
        ttl_seconds: int = 300,
        dedupe_key: str | None = None,
    ) -> Proposal:
        body: dict[str, Any] = {
            "tool": tool, "action": action, "summary": summary,
            "requested_by": requested_by, "ttl_seconds": ttl_seconds,
        }
        if dedupe_key:
            body["dedupe_key"] = dedupe_key
        _status, resp = self._request("POST", "/v1/proposals", body,
                                      role="proposer")
        return Proposal(
            request_id=resp["request_id"], status=resp.get("status", ""),
            action_digest=resp.get("action_digest", ""),
            summary=resp.get("summary", ""),
            deduplicated=bool(resp.get("deduplicated", False)),
        )

    def proposal_status(self, request_id: str) -> dict[str, Any]:
        _status, body = self._request(
            "GET", f"/v1/proposals/{request_id}", None, role="proposer")
        return body

    def wait_verified(
        self,
        request_id: str,
        *,
        poll_interval: float = 0.25,
        timeout: float | None = None,
    ) -> Verified:
        """Poll until approved (returns the verified payload) or terminal
        (raises ApprovalRejected with the approver's reason)."""
        import time

        deadline = time.monotonic() + timeout if timeout else None
        while True:
            try:
                _status, body = self._request(
                    "GET", f"/v1/proposals/{request_id}/verified", None,
                    role="proposer")
                return Verified(
                    request_id=body["request_id"], action=body["action"],
                    canonical_json=body.get("canonical_json", ""),
                    action_digest=body.get("action_digest", ""),
                )
            except ClientHTTPError as exc:
                if exc.status != 409:
                    raise
            state = self.proposal_status(request_id)
            outcome = state.get("outcome") or {}
            status = outcome.get("status") or state.get("status", "")
            if status and status != "pending":
                raise ApprovalRejected(request_id, status,
                                       outcome.get("reason") or "")
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError(
                    f"proposal {request_id} not verified within {timeout}s")
            time.sleep(poll_interval)

    def approve(self, request_id: str, responder: str,
                signature: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"responder": responder}
        if signature:
            body["signature"] = signature
        _status, resp = self._request(
            "POST", f"/v1/proposals/{request_id}/approve", body,
            role="approver")
        return resp

    def reject(self, request_id: str, responder: str,
               reason: str) -> dict[str, Any]:
        _status, resp = self._request(
            "POST", f"/v1/proposals/{request_id}/reject",
            {"responder": responder, "reason": reason}, role="approver")
        return resp
