"""Postgres store of the news digest (schema `news`, db/news/) and the check of its role."""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any

from news_digest.feeds import FeedItem
from news_digest.outbox import KIND, Outbox, PostgresOutbox
from news_digest.store import (
    AssessmentRow,
    DigestInfo,
    FetchHistory,
    FetchRow,
    Item,
    NewDigest,
    Week,
    published,
)

PRIVILEGE_FLAGS = (
    "superuser",
    "createrole",
    "createdb",
    "bypassrls",
    "owns_database",
    "owns_schema",
    "create_on_database",
    "create_on_schema",
)
PRIVILEGE_SQL = """
SELECT current_user::text, n.oid IS NOT NULL,
       r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolbypassrls,
       pg_has_role(current_user, d.datdba, 'MEMBER'),
       coalesce(pg_has_role(current_user, n.nspowner, 'MEMBER'), false),
       has_database_privilege(current_database(), 'CREATE'),
       coalesce(has_schema_privilege(n.oid, 'CREATE'), false)
  FROM pg_roles r
  JOIN pg_database d ON d.datname = current_database()
  LEFT JOIN pg_namespace n ON n.nspname = 'news'
 WHERE r.rolname = current_user
"""
# Per table: ownership, rights that could change or remove rows, and every column it may update
TABLES_SQL = """
SELECT c.relname::text,
       pg_has_role(current_user, c.relowner, 'MEMBER'),
       has_table_privilege(c.oid, 'DELETE'),
       has_table_privilege(c.oid, 'TRUNCATE'),
       has_table_privilege(c.oid, 'TRIGGER'),
       ARRAY(SELECT a.attname::text FROM pg_attribute a
              WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                AND has_column_privilege(c.oid, a.attnum, 'UPDATE'))
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'news' AND c.relkind IN ('r', 'p')
 ORDER BY 1
"""
MAY_UPDATE: dict[str, set[str]] = {
    "runs": {"status", "finished_at", "error"},
    "digests": {"delivered_at"},
    "notifications": {
        "status",
        "attempts",
        "last_error",
        "message_id",
        "last_attempt_at",
        "sent_at",
        "reported_at",
    },
}
MAX_FLAWS_SHOWN = 8
TRIGGER_SQL = """
SELECT EXISTS (SELECT 1 FROM pg_trigger t
                WHERE t.tgrelid = to_regclass('news.assessments')
                  AND t.tgname = 'assessments_append_only' AND t.tgenabled <> 'D')
"""


def require_agent_credentials() -> None:
    """DATABASE_URL is for tests and admin work only; the role check below still applies to it."""
    if os.getenv("DATABASE_URL"):
        return
    if not (os.getenv("PGUSER") or "").strip() or not os.getenv("PGPASSWORD"):
        raise SystemExit(
            "refusing to start: no database credentials. Set NEWS_AGENT_USER and "
            "NEWS_AGENT_PASSWORD in .env and run ops/create-news-db.sh"
        )


def require_least_privilege(conn: Any) -> str:
    """Refuse the owner and any role that could change the schema or stored rows. Rights in other
    databases are not checked: Postgres lets every role connect to them by default (PUBLIC)."""
    with conn.cursor() as cur:
        cur.execute(PRIVILEGE_SQL)
        user, has_schema, *flags = cur.fetchone()
        if not has_schema:
            raise SystemExit(
                "refusing to start: schema news is missing. Run ops/create-news-db.sh"
            )
        bad = [name for name, on in zip(PRIVILEGE_FLAGS, flags) if on]
        cur.execute(TABLES_SQL)
        for table, owns, delete, truncate, trigger, columns in cur.fetchall():
            if owns:
                bad.append(f"owns news.{table}")
            for name, on in (
                ("DELETE", delete),
                ("TRUNCATE", truncate),
                ("TRIGGER", trigger),
            ):
                if on:
                    bad.append(f"{name} on news.{table}")
            extra = sorted(set(columns) - MAY_UPDATE.get(table, set()))
            if extra:
                bad.append(f"UPDATE on news.{table} ({', '.join(extra)})")
        cur.execute(TRIGGER_SQL)
        if not cur.fetchone()[0]:
            bad.append("append-only trigger on news.assessments missing or disabled")
    if bad:
        if len(bad) > MAX_FLAWS_SHOWN:
            bad = [*bad[:MAX_FLAWS_SHOWN], f"and {len(bad) - MAX_FLAWS_SHOWN} more"]
        raise SystemExit(
            f"refusing to start: role {user!r} breaks least privilege ({'; '.join(bad)}). "
            "Connect as NEWS_AGENT_USER, never as the owner; grants: db/news/002_role.sql"
        )
    return user


def open_store(read_only: bool = False) -> PostgresStore:
    """Connect as the agent role and check it. `read_only` (dry run): Postgres refuses every write."""
    require_agent_credentials()
    store = PostgresStore(read_only=read_only)
    try:
        require_least_privilege(store.conn)
    except BaseException:
        store.close()
        raise
    return store


ITEM_COLUMNS = "id, source, title, url, published_at, excerpt, cves, first_seen_at"


class PostgresStore:
    """Each method commits on its own, so a crash leaves a consistent, inspectable state."""

    def __init__(self, conninfo: str | None = None, read_only: bool = False):
        import psycopg  # imported here so the offline tests need no database driver

        self.conn = psycopg.connect(
            conninfo if conninfo is not None else os.getenv("DATABASE_URL", ""),
            autocommit=True,
        )
        if read_only:
            self.conn.execute("SET default_transaction_read_only = on")
        self._outbox = PostgresOutbox(self.conn)

    @property
    def outbox(self) -> Outbox:
        return self._outbox

    def close(self) -> None:
        self.conn.close()

    def _one(self, sql: str, args: Any = ()) -> Any:
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(sql, args)
            return cur.fetchone()

    def start_run(self, job: str, now: datetime, trace_id: str | None = None) -> int:
        return self._one(
            "INSERT INTO news.runs (job, started_at, trace_id) VALUES (%s, %s, %s) RETURNING id",
            (job, now, trace_id),
        )[0]

    def finish_run(
        self, run_id: int, status: str, now: datetime, error: str | None = None
    ) -> None:
        with self.conn.transaction():
            self.conn.execute(
                "UPDATE news.runs SET status = %s, finished_at = %s, error = %s WHERE id = %s",
                (status, now, error, run_id),
            )

    def fetch_history(self, source: str) -> FetchHistory:
        recent, last_ok, first = self._one(
            """SELECT ARRAY(SELECT ok FROM news.fetches WHERE source = %(s)s
                             ORDER BY id DESC LIMIT 3),
                      max(fetched_at) FILTER (WHERE ok), min(fetched_at)
                 FROM news.fetches WHERE source = %(s)s""",
            {"s": source},
        )
        return FetchHistory(tuple(recent), last_ok, first)

    def save_fetch(self, run_id: int, now: datetime, row: FetchRow) -> None:
        with self.conn.transaction():
            self.conn.execute(
                "INSERT INTO news.fetches (run_id, source, fetched_at, ok, http_status, items_read, "
                "items_new, error_type) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    run_id,
                    row.source,
                    now,
                    row.ok,
                    row.http_status,
                    row.items_read,
                    row.items_new,
                    row.error_type,
                ),
            )

    def known_keys(self, keys: list[str]) -> set[str]:
        rows = self.conn.execute(
            "SELECT url_key FROM news.items WHERE url_key = ANY(%s)", (keys,)
        ).fetchall()
        return {r[0] for r in rows}

    def save_items(
        self, run_id: int, source: str, now: datetime, items: list[FeedItem]
    ) -> int:
        new = 0
        with self.conn.transaction(), self.conn.cursor() as cur:
            for i in items:
                cur.execute(
                    "INSERT INTO news.items (run_id, source, title, url, url_key, published_at, "
                    "excerpt, cves, first_seen_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) "
                    "ON CONFLICT (url_key) DO NOTHING",
                    (
                        run_id,
                        source,
                        i.title,
                        i.url,
                        i.url_key,
                        published(i),
                        i.excerpt,
                        list(i.cves),
                        now,
                    ),
                )
                new += cur.rowcount
        return new

    def items_between(self, start: datetime, end: datetime) -> list[Item]:
        rows = self.conn.execute(
            f"SELECT {ITEM_COLUMNS} FROM news.items "
            "WHERE first_seen_at > %s AND first_seen_at <= %s ORDER BY id",
            (start, end),
        ).fetchall()
        return [
            Item(id_, source, title, url, at, excerpt, tuple(cves), seen)
            for id_, source, title, url, at, excerpt, cves, seen in rows
        ]

    def last_window_end(self) -> datetime | None:
        return self._one("SELECT max(window_end) FROM news.digests")[0]

    def digest_for_week(self, week: Week) -> DigestInfo | None:
        row = self._one(
            "SELECT id, window_start, window_end FROM news.digests "
            "WHERE iso_year = %s AND iso_week = %s",
            week,
        )
        return DigestInfo(*row) if row else None

    def digest_week(self, digest_id: int) -> Week:
        year, week = self._one(
            "SELECT iso_year, iso_week FROM news.digests WHERE id = %s", (digest_id,)
        )
        return year, week

    def save_assessments(
        self, run_id: int, rows: list[AssessmentRow]
    ) -> dict[int, int]:
        from psycopg.types.json import Jsonb

        ids: dict[int, int] = {}
        with self.conn.transaction(), self.conn.cursor() as cur:
            for r in rows:
                cur.execute(
                    "INSERT INTO news.assessments (run_id, item_id, model, prompt_version, answer, "
                    "guard_result, reasons, input_tokens, output_tokens, trace_id) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
                    (
                        run_id,
                        r.item_id,
                        r.model,
                        r.prompt_version,
                        Jsonb(r.answer) if r.answer is not None else None,
                        r.guard_result,
                        r.reasons,
                        r.input_tokens,
                        r.output_tokens,
                        r.trace_id,
                    ),
                )
                row = cur.fetchone()
                assert row is not None  # INSERT ... RETURNING returns the new row
                ids[r.item_id] = row[0]
        return ids

    def save_digest(self, d: NewDigest) -> int:
        """Digest, its items, its notification and the failures it names: all or nothing."""
        from psycopg.types.json import Jsonb

        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                "INSERT INTO news.digests (run_id, iso_year, iso_week, window_start, window_end, "
                "counts, markdown, cost_usd, trace_id) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
                (
                    d.run_id,
                    *d.week,
                    d.window_start,
                    d.window_end,
                    Jsonb(d.counts),
                    d.markdown,
                    d.cost_usd,
                    d.trace_id,
                ),
            )
            row = cur.fetchone()
            assert row is not None  # INSERT ... RETURNING returns the new row
            digest_id = row[0]
            for n, i in enumerate(d.items, 1):
                cur.execute(
                    "INSERT INTO news.digest_items (digest_id, item_id, position, reason, "
                    "placement, assessment_id) VALUES (%s, %s, %s, %s, %s, %s)",
                    (digest_id, i.item_id, n, i.reason, i.placement, i.assessment_id),
                )
            cur.execute(
                "INSERT INTO news.notifications (kind, ref_ids, caption, filename, document) "
                "VALUES (%s, %s, %s, %s, %s)",
                (KIND, [digest_id], d.message, d.filename, d.markdown),
            )
            cur.execute(
                "UPDATE news.notifications SET reported_at = now() "
                "WHERE id = ANY(%s) AND status = 'failed' AND reported_at IS NULL",
                (d.reported,),
            )
        return digest_id

    def mark_delivered(self, digest_id: int) -> None:
        with self.conn.transaction():
            self.conn.execute(
                "UPDATE news.digests SET delivered_at = now() "
                "WHERE id = %s AND delivered_at IS NULL",
                (digest_id,),
            )
