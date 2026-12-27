"""Durable execution outbox (SQLite).

Records intent *before* a tool runs and the result *after* it returns,
keyed by an execution key (default: the approved action digest, stable
across retries of the same workflow; callers may pass an explicit key).
A retry whose key already has an EXECUTED row replays the recorded
result instead of re-running the tool.

Honest limits: a crash *during* the tool (after its side effect, before
the result is recorded) leaves the row EXECUTING and a blind retry can
duplicate the effect. Cooperating tools close that window by reading
`current_execution_key()` and deduplicating downstream on it. Results
must be JSON-serializable to be replayed; a non-serializable result is
recorded as EXECUTED with a null result (retry will not re-run).
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextvars import ContextVar
from pathlib import Path

_execution_key: ContextVar[str | None] = ContextVar(
    "guarded_execution_key", default=None
)


def current_execution_key() -> str | None:
    """The outbox key of the tool call currently executing, if any."""
    return _execution_key.get()


class Outbox:
    def __init__(self, path: str | Path) -> None:
        # check_same_thread=False + lock: safe to share across threads.
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS executions ("
            " execution_key TEXT PRIMARY KEY,"
            " tool TEXT NOT NULL,"
            " action_digest TEXT NOT NULL,"
            " status TEXT NOT NULL,"
            " result_json TEXT,"
            " error TEXT,"
            " updated_at REAL NOT NULL)"
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def get(self, execution_key: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT execution_key, tool, action_digest, status, result_json, error"
                " FROM executions WHERE execution_key = ?",
                (execution_key,),
            ).fetchone()
        if row is None:
            return None
        return {
            "execution_key": row[0], "tool": row[1], "action_digest": row[2],
            "status": row[3], "result_json": row[4], "error": row[5],
        }

    def begin(self, execution_key: str, tool: str, action_digest: str) -> None:
        """Record intent if absent, then claim the row for execution."""
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO executions"
                " (execution_key, tool, action_digest, status, updated_at)"
                " VALUES (?, ?, ?, 'prepared', ?)",
                (execution_key, tool, action_digest, time.time()),
            )
            self._conn.execute(
                "UPDATE executions SET status = 'executing', error = NULL,"
                " updated_at = ? WHERE execution_key = ?",
                (time.time(), execution_key),
            )
            self._conn.commit()

    def try_claim(self, execution_key: str, tool: str, action_digest: str,
                  lease_seconds: float = 30.0) -> bool:
        """Atomic cross-process claim with a lease. True iff THIS caller
        transitioned the row to 'executing'. Claimable states:
        prepared, failed, and EXECUTING rows whose lease expired
        (updated_at older than lease_seconds - owner presumed dead
        after a crash mid-tool). A fresh EXECUTING row is owned by a
        live peer: False means do not run the tool; poll get() for the
        EXECUTED row instead. The single conditional UPDATE is the
        claim; the in-process lock only serializes this connection."""
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO executions"
                " (execution_key, tool, action_digest, status, updated_at)"
                " VALUES (?, ?, ?, 'prepared', ?)",
                (execution_key, tool, action_digest, now),
            )
            cur = self._conn.execute(
                "UPDATE executions SET status = 'executing', error = NULL,"
                " updated_at = ? WHERE execution_key = ? AND ("
                "   status IN ('prepared', 'failed')"
                "   OR (status = 'executing' AND updated_at < ?))",
                (now, execution_key, now - lease_seconds),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def mark_executed(self, execution_key: str, result) -> None:
        try:
            result_json = json.dumps(result, allow_nan=False)
            error = None
        except (TypeError, ValueError):
            result_json, error = None, f"non-serializable result: {type(result).__name__}"
        with self._lock:
            self._conn.execute(
                "UPDATE executions SET status = 'executed', result_json = ?,"
                " error = ?, updated_at = ? WHERE execution_key = ?",
                (result_json, error, time.time(), execution_key),
            )
            self._conn.commit()

    def mark_failed(self, execution_key: str, error: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE executions SET status = 'failed', error = ?, updated_at = ?"
                " WHERE execution_key = ?",
                (error, time.time(), execution_key),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
