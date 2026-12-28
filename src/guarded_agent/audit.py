"""Unified audit trail: screening, policy, proposals, decisions, executions.

One append-only SQLite table for every layer of a run, so a single
query answers "what happened to this action?" across the composite.
The gate's own transition log remains the system of record for
decisions; this log is the composite's cross-layer view (the
production-monitoring hook: alert on kinds/outcomes externally).
"""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path


# Escape table for _safe: control chars (except tab/newline, which the
# whitespace-collapse below handles) and Latin-1 non-printables in the
# 0x80-0xFF band. Built once; str.translate runs this in C (~13x faster
# than the previous per-char loop on a 500-char detail).
_SAFE_TRANSLATE = {
    **{i: f"\\x{i:02x}" for i in range(0x00, 0x20) if i not in (0x09, 0x0A)},
    **{i: f"\\u{i:04x}" for i in range(0x80, 0x100)},
}


def _safe(text: str, limit: int = 500) -> str:
    return " ".join(text.translate(_SAFE_TRANSLATE).split())[:limit]


class AuditLog:
    def __init__(self, path: str | Path) -> None:
        # check_same_thread=False + lock: the sidecar records from handler
        # threads while the connection is created in the main thread.
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS audit_events ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " ts REAL NOT NULL,"
            " kind TEXT NOT NULL,"
            " tool TEXT,"
            " request_id TEXT,"
            " outcome TEXT,"
            " detail TEXT)"
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def record(
        self,
        kind: str,
        *,
        tool: str | None = None,
        request_id: str | None = None,
        outcome: str | None = None,
        detail: str = "",
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit_events (ts, kind, tool, request_id, outcome, detail)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (time.time(), kind, tool, request_id, outcome, _safe(detail)),
            )
            self._conn.commit()

    def events(self, kind: str | None = None, limit: int = 100) -> list[dict]:
        with self._lock:
            if kind is None:
                rows = self._conn.execute(
                    "SELECT id, ts, kind, tool, request_id, outcome, detail"
                    " FROM audit_events ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT id, ts, kind, tool, request_id, outcome, detail"
                    " FROM audit_events WHERE kind = ? ORDER BY id DESC LIMIT ?",
                    (kind, limit),
                ).fetchall()
        return [
            {"id": r[0], "ts": r[1], "kind": r[2], "tool": r[3],
             "request_id": r[4], "outcome": r[5], "detail": r[6]}
            for r in rows
        ]

    def summary(self) -> dict:
        with self._lock:
            by_kind = dict(
                self._conn.execute(
                    "SELECT kind, COUNT(*) FROM audit_events GROUP BY kind"
                ).fetchall()
            )
            by_outcome = dict(
                self._conn.execute(
                    "SELECT outcome, COUNT(*) FROM audit_events"
                    " WHERE outcome IS NOT NULL GROUP BY outcome"
                ).fetchall()
            )
            total = self._conn.execute(
                "SELECT COUNT(*) FROM audit_events").fetchone()[0]
        return {"total": total, "by_kind": by_kind, "by_outcome": by_outcome}
