"""Notification outbox: a digest message is stored before it is sent, so a failed send can be repeated
from the stored text without a model call. Small copy of cve_triage/outbox.py; table news.notifications.

    pending()             everything still to send, oldest first
    record(id, ...)       one send attempt: message_id -> sent; error -> stays pending or, with
                          give_up, becomes failed
    unreported_failures() failed notifications no later digest has named yet

New notifications are written by Store.save_digest, in one transaction with their digest.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Protocol

KIND = "weekly"
MAX_ATTEMPTS = 2  # then `failed`, and the next digest names it
COLUMNS = (
    "id",
    "kind",
    "ref_ids",
    "caption",
    "filename",
    "document",
    "status",
    "attempts",
    "last_error",
    "message_id",
    "created_at",
    "last_attempt_at",
    "sent_at",
    "reported_at",
)


class Outbox(Protocol):
    def pending(self) -> list[dict[str, Any]]: ...
    def record(
        self,
        nid: int,
        *,
        message_id: int | None = None,
        error: str | None = None,
        give_up: bool = False,
    ) -> None: ...
    def unreported_failures(self) -> list[dict[str, Any]]: ...


class MemoryOutbox:
    """In-memory Outbox for offline tests; same transitions as the Postgres one."""

    def __init__(self) -> None:
        self.rows: dict[int, dict[str, Any]] = {}

    def add(self, ref_id: int, caption: str, filename: str, document: str) -> int:
        nid = len(self.rows) + 1
        self.rows[nid] = {
            **dict.fromkeys(COLUMNS),
            "id": nid,
            "kind": KIND,
            "ref_ids": [ref_id],
            "caption": caption,
            "filename": filename,
            "document": document,
            "status": "pending",
            "attempts": 0,
            "created_at": datetime.now(UTC),
        }
        return nid

    def pending(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.rows.values() if r["status"] == "pending"]

    def record(
        self,
        nid: int,
        *,
        message_id: int | None = None,
        error: str | None = None,
        give_up: bool = False,
    ) -> None:
        r, now = self.rows[nid], datetime.now(UTC)
        if r["status"] != "pending":
            return
        r.update(attempts=r["attempts"] + 1, last_attempt_at=now)
        if message_id is not None:
            r.update(status="sent", message_id=message_id, sent_at=now)
        else:
            r.update(last_error=error, status="failed" if give_up else "pending")

    def unreported_failures(self) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self.rows.values()
            if r["status"] == "failed" and r["reported_at"] is None
        ]

    def mark_reported(self, ids: list[int]) -> None:
        for i in ids:
            self.rows[i]["reported_at"] = datetime.now(UTC)


class PostgresOutbox:
    """news.notifications over an autocommit psycopg connection."""

    def __init__(self, conn: Any):
        self.conn = conn

    def _rows(self, where: str) -> list[dict[str, Any]]:
        with self.conn.cursor() as cur:
            cur.execute(
                f"SELECT {', '.join(COLUMNS)} FROM news.notifications WHERE {where} ORDER BY id"
            )
            return [dict(zip(COLUMNS, row)) for row in cur.fetchall()]

    def pending(self) -> list[dict[str, Any]]:
        return self._rows("status = 'pending'")

    def record(
        self,
        nid: int,
        *,
        message_id: int | None = None,
        error: str | None = None,
        give_up: bool = False,
    ) -> None:
        # only a pending row moves; a sent or failed one is final
        with self.conn.transaction(), self.conn.cursor() as cur:
            if message_id is not None:
                cur.execute(
                    "UPDATE news.notifications SET status = 'sent', message_id = %s, "
                    "attempts = attempts + 1, last_attempt_at = now(), sent_at = now() "
                    "WHERE id = %s AND status = 'pending'",
                    (message_id, nid),
                )
            else:
                cur.execute(
                    "UPDATE news.notifications SET status = %s, last_error = %s, "
                    "attempts = attempts + 1, last_attempt_at = now() "
                    "WHERE id = %s AND status = 'pending'",
                    ("failed" if give_up else "pending", error, nid),
                )

    def unreported_failures(self) -> list[dict[str, Any]]:
        return self._rows("status = 'failed' AND reported_at IS NULL")
