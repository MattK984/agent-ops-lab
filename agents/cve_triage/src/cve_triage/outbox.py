"""Notification outbox (Q-2.1-09): alerts are stored before they are sent, so a failed send can be
retried from the stored text. Schema: db/migrations/004_notifications.sql.

    add()                 store a new notification as pending (attempts 0)
    pending()             everything still to send, oldest first
    record(id, ...)       one send attempt: message_id -> sent, error -> stays pending or, with
                          give_up, becomes failed
    unreported_failures() failed notifications no later alert has named yet
    mark_reported(ids)    a later alert named them
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Protocol

KINDS = ("daily", "weekly", "watch")  # watch: since migration 009
MAX_ATTEMPTS = (
    2  # his choice 2026-12-04: two tries, then `failed` and a warning in the next alert
)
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
    def add(
        self, kind: str, ref_ids: list[int], caption: str, filename: str, document: str
    ) -> int: ...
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
    def mark_reported(self, ids: list[int]) -> None: ...


def _check(kind: str, ref_ids: list[int]) -> None:
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}, not {kind!r}")
    if not ref_ids:
        raise ValueError(
            "ref_ids must name the run(s), weekly digest or watch report the notification belongs to"
        )


class MemoryOutbox:
    """In-memory Outbox for offline tests; same transitions as the Postgres one."""

    def __init__(self) -> None:
        self.rows: dict[int, dict[str, Any]] = {}

    def add(self, kind, ref_ids, caption, filename, document):
        _check(kind, ref_ids)
        nid = len(self.rows) + 1
        self.rows[nid] = {
            "id": nid,
            "kind": kind,
            "ref_ids": list(ref_ids),
            "caption": caption,
            "filename": filename,
            "document": document,
            "status": "pending",
            "attempts": 0,
            "last_error": None,
            "message_id": None,
            "created_at": datetime.now(UTC),
            "last_attempt_at": None,
            "sent_at": None,
            "reported_at": None,
        }
        return nid

    def pending(self):
        return [dict(r) for r in self.rows.values() if r["status"] == "pending"]

    def record(self, nid, *, message_id=None, error=None, give_up=False):
        r, now = self.rows[nid], datetime.now(UTC)
        if r["status"] != "pending":
            return
        r.update(attempts=r["attempts"] + 1, last_attempt_at=now)
        if message_id is not None:
            r.update(status="sent", message_id=message_id, sent_at=now)
        else:
            r.update(last_error=error, status="failed" if give_up else "pending")

    def unreported_failures(self):
        return [
            dict(r)
            for r in self.rows.values()
            if r["status"] == "failed" and r["reported_at"] is None
        ]

    def mark_reported(self, ids):
        for i in ids:
            if self.rows[i]["status"] == "failed":
                self.rows[i]["reported_at"] = self.rows[i][
                    "reported_at"
                ] or datetime.now(UTC)


class PostgresOutbox:
    """cve.notifications over an autocommit psycopg connection (PostgresStore.conn or weekly's conn)."""

    def __init__(self, conn: Any):
        self.conn = conn

    def _rows(self, where: str) -> list[dict[str, Any]]:
        with self.conn.cursor() as cur:
            cur.execute(
                f"SELECT {', '.join(COLUMNS)} FROM cve.notifications WHERE {where} ORDER BY id"
            )
            return [dict(zip(COLUMNS, row)) for row in cur.fetchall()]

    def add(self, kind, ref_ids, caption, filename, document):
        _check(kind, ref_ids)
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                "INSERT INTO cve.notifications (kind, ref_ids, caption, filename, document) "
                "VALUES (%s, %s, %s, %s, %s) RETURNING id",
                (kind, list(ref_ids), caption, filename, document),
            )
            return cur.fetchone()[0]

    def pending(self):
        return self._rows("status = 'pending'")

    def record(self, nid, *, message_id=None, error=None, give_up=False):
        # only a pending row moves; a sent or failed one is final
        with self.conn.transaction(), self.conn.cursor() as cur:
            if message_id is not None:
                cur.execute(
                    "UPDATE cve.notifications SET status = 'sent', message_id = %s, attempts = attempts + 1, "
                    "last_attempt_at = now(), sent_at = now() WHERE id = %s AND status = 'pending'",
                    (message_id, nid),
                )
            else:
                cur.execute(
                    "UPDATE cve.notifications SET status = %s, last_error = %s, attempts = attempts + 1, "
                    "last_attempt_at = now() WHERE id = %s AND status = 'pending'",
                    ("failed" if give_up else "pending", error, nid),
                )

    def unreported_failures(self):
        return self._rows("status = 'failed' AND reported_at IS NULL")

    def mark_reported(self, ids):
        if not ids:
            return
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                "UPDATE cve.notifications SET reported_at = now() "
                "WHERE id = ANY(%s) AND status = 'failed' AND reported_at IS NULL",
                (list(ids),),
            )
