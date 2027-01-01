"""Postgres persistence for the CVE triage agent (schema `cve`, see db/init/001_cve_memory.sql).

Connection: DATABASE_URL if set, otherwise the standard libpq variables
(PGHOST, PGUSER, PGPASSWORD, PGDATABASE), which compose.yaml passes in.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from cve_triage.matcher import MatchResult
from cve_triage.normalize import NormalizedCve
from cve_triage.trust import (
    APPROVAL,
    DEFAULT_ORDER,
    DEFAULT_TIERS,
    SIMILARITY,
    filter_recall,
    order_recall,
    tier_of,
)


class Store(Protocol):
    def last_ok_window_end(self) -> datetime | None: ...
    def start_run(self, window_start: datetime, window_end: datetime) -> int: ...
    def save_cves(self, cves: list[tuple[NormalizedCve, dict[str, Any]]]) -> int: ...
    def save_matches(self, run_id: int, matches: list[MatchResult]) -> int: ...
    def finish_run(
        self,
        run_id: int,
        *,
        status: str,
        cves_fetched: int | None = None,
        matches_found: int | None = None,
        langsmith_trace: str | None = None,
        error: str | None = None,
        cost_usd: float | None = None,
    ) -> None: ...
    # checkpoint B
    def latest_fingerprints(
        self, keys: list[tuple[str, str]]
    ) -> dict[tuple[str, str], dict[str, Any]]: ...
    def recall(
        self,
        embedding: list[float],
        k: int,
        exclude_run_id: int,
        exclude_pair: tuple[str, str] | None = None,
        tiers: tuple[str, ...] = DEFAULT_TIERS,
        order: str = DEFAULT_ORDER,
    ) -> list[dict[str, Any]]: ...
    def cve_record(self, cve_id: str) -> dict[str, Any] | None: ...
    def save_analyses(self, rows: list[dict[str, Any]]) -> int: ...
    def save_digest(self, run_id: int, markdown: str) -> None: ...
    def mark_digest_delivered(self, run_id: int) -> None: ...
    def deferred_backlog(self) -> list[dict[str, Any]]: ...
    # current-finding state (PROJ-7, migration 005)
    def findings_for_reconcile(self) -> list[dict[str, Any]]: ...
    def cve_records(self, cve_ids: list[str]) -> dict[str, dict[str, Any]]: ...
    def save_finding_events(self, run_id: int, events: list[dict[str, Any]]) -> int: ...
    # decisions and explain (PROJ-8, migration 006)
    def pair_state(self, cve_id: str, host_id: str) -> dict[str, Any] | None: ...
    def current_decision(self, cve_id: str, host_id: str) -> dict[str, Any] | None: ...
    def save_decision(self, row: dict[str, Any]) -> int: ...
    def pair_history(
        self, cve_id: str, host_id: str
    ) -> dict[str, list[dict[str, Any]]]: ...
    # trust tiers (PROJ-9, migration 007)
    def analysis_record(self, analysis_id: int) -> dict[str, Any] | None: ...
    # evidence pack (PROJ-31)
    def last_ok_run(self) -> dict[str, Any] | None: ...
    def cve_facts(self, cve_id: str) -> dict[str, Any] | None: ...


# Finding events that change open/retired (written by daily runs). Decision events (PROJ-8) share
# the table but every reader of state ignores them.
STATE_EVENTS = ("retired", "reopened")
DECISION = "decision"
# Decision reasons of a risk decision (PROJ-8). An approval (PROJ-9, reason analysis_approved) is a
# decision event too, but never counts as the pair's current (risk) decision.
RISK_REASONS = ("risk_accepted", "acceptance_revoked")


def _vec(v: list[float] | None) -> str | None:
    """pgvector text literal; avoids a client-side pgvector dependency."""
    return None if v is None else "[" + ",".join(f"{x:.7g}" for x in v) + "]"


# ---------------------------------------------------------------- least privilege (Q-2.1-08)


def require_agent_credentials() -> None:
    """Refuse to start without the dedicated agent login (CVE_AGENT_USER / CVE_AGENT_PASSWORD in .env,
    passed as PGUSER / PGPASSWORD by compose.yaml). DATABASE_URL is for tests and admin work only;
    the database check below still applies to it."""
    if os.getenv("DATABASE_URL"):
        return
    if not (os.getenv("PGUSER") or "").strip() or not os.getenv("PGPASSWORD"):
        raise SystemExit(
            "refusing to start: no agent database credentials. Set CVE_AGENT_USER and "
            "CVE_AGENT_PASSWORD in .env (role from db/migrations/002_cve_agent_role.sql); "
            "the agent never connects as the database owner."
        )


PRIVILEGE_SQL = """
SELECT current_user::text,
       r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolbypassrls,
       pg_has_role(current_user, d.datdba, 'MEMBER'),
       coalesce(pg_has_role(current_user, n.nspowner, 'MEMBER'), false),
       has_database_privilege(current_database(), 'CREATE'),
       coalesce(has_schema_privilege(n.oid, 'CREATE'), false)
  FROM pg_roles r
  JOIN pg_database d ON d.datname = current_database()
  LEFT JOIN pg_namespace n ON n.nspname = 'cve'
 WHERE r.rolname = current_user
"""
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


# Every relation in schema `cve`: who owns it, and which grants could change or remove rows.
# Sequences only count for ownership (the privilege columns are NULL for them).
TABLES_SQL = """
SELECT c.relname::text,
       pg_has_role(current_user, c.relowner, 'MEMBER'),
       CASE WHEN c.relkind IN ('r', 'p') THEN has_table_privilege(c.oid, 'DELETE') END,
       CASE WHEN c.relkind IN ('r', 'p') THEN has_table_privilege(c.oid, 'TRUNCATE') END,
       CASE WHEN c.relkind IN ('r', 'p') THEN has_any_column_privilege(c.oid, 'UPDATE') END,
       CASE WHEN c.relkind IN ('r', 'p') THEN has_table_privilege(c.oid, 'TRIGGER') END
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'cve' AND c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f')
 ORDER BY 1
"""
# Append-only tables: INSERT and SELECT only. TRUNCATE matters on its own, because the
# row-level trigger on cve.analyses does not fire for it.
APPEND_ONLY = ("analyses", "matches", "finding_events")
# (table, trigger) that block UPDATE/DELETE on the audit tables; each must exist and be enabled
APPEND_ONLY_TRIGGERS = (
    ("analyses", "analyses_append_only"),
    ("finding_events", "finding_events_append_only"),
)
TRIGGER_SQL = """
SELECT EXISTS (SELECT 1 FROM pg_trigger t
                WHERE t.tgrelid = to_regclass('cve.' || %s)
                  AND t.tgname = %s AND t.tgenabled <> 'D')
"""


# Columns of cve.finding_events the connected role may INSERT. Read from the catalog, because asking
# has_column_privilege for a column by name fails on a database that does not have it yet.
INSERT_COLUMNS_SQL = """
SELECT a.attname::text, has_column_privilege(c.oid, a.attnum, 'INSERT')
  FROM pg_attribute a
  JOIN pg_class c ON c.oid = a.attrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'cve' AND c.relname = 'finding_events' AND a.attnum > 0 AND NOT a.attisdropped
"""
RISK_OWNER = "cve_risk_owner"  # the login of a person, never of a job (migration 008)
RISK_OWNER_MIGRATION = "db/migrations/008_risk_owner.sql"
SESSION_SQL = """
SELECT current_database()::text, session_user = current_user,
       coalesce((SELECT has_schema_privilege(oid, 'USAGE')
                   FROM pg_namespace WHERE nspname = 'cve'), false)
"""


class MissingMigration(Exception):
    """The database has no migration 008 (or not its grants). Carries the database name."""


def trigger_problem(table: str, trigger: str) -> str:
    return f"trigger {trigger} on cve.{table} missing or disabled"


def insert_columns(cur: Any) -> dict[str, bool]:
    cur.execute(INSERT_COLUMNS_SQL)
    return dict(cur.fetchall())


def privilege_problems(
    conn: Any, no_update: tuple[str, ...] | None = APPEND_ONLY
) -> tuple[str, list[str]]:
    """What the agent and the risk owner must both not have: superuser, role/db creation, BYPASSRLS,
    owning the database, the `cve` schema or any relation in it, CREATE (DDL), DELETE / TRUNCATE /
    TRIGGER on any cve table, UPDATE on the tables in `no_update` (None = every one), or a
    missing/disabled append-only trigger. Returns the role name and the problems found."""
    with conn.cursor() as cur:
        cur.execute(PRIVILEGE_SQL)
        user, *flags = cur.fetchone()
        bad = [name for name, on in zip(PRIVILEGE_FLAGS, flags) if on]
        cur.execute(TABLES_SQL)
        for rel, owns, delete, truncate, update, trigger in cur.fetchall():
            if owns:
                bad.append(f"owns cve.{rel}")
            bad += [
                f"{priv} on cve.{rel}"
                for priv, on in (
                    ("DELETE", delete),
                    ("TRUNCATE", truncate),
                    ("TRIGGER", trigger),
                )
                if on
            ]
            if update and (no_update is None or rel in no_update):
                bad.append(f"UPDATE on cve.{rel}")
        for table, trigger in APPEND_ONLY_TRIGGERS:
            cur.execute(TRIGGER_SQL, (table, trigger))
            if not cur.fetchone()[0]:
                bad.append(trigger_problem(table, trigger))
    return user, bad


def agent_problems(conn: Any) -> tuple[str, list[str]]:
    """What the agent's role must not have: `privilege_problems`, and being able to write a decision
    (PROJ-22). Returns the role name and the problems found. Never exits: the evidence pack shows them."""
    user, bad = privilege_problems(conn)
    with conn.cursor() as cur:
        may_insert = insert_columns(cur)
    missing = [c for c in ("actor", "recorded_by") if c not in may_insert]
    if missing:
        bad.append(
            f"cve.finding_events has no column {' and '.join(missing)}: "
            f"apply {RISK_OWNER_MIGRATION}"
        )
    elif may_insert["actor"]:
        bad.append(
            "INSERT on cve.finding_events.actor, so it could write a decision: "
            f"apply {RISK_OWNER_MIGRATION}"
        )
    return user, bad


def require_least_privilege(conn: Any, reported_apart: tuple[str, ...] = ()) -> str:
    """Check the agent's role before any work (`agent_problems`). Returns the role name; exits loudly
    if there is a problem.
    `reported_apart`: problems the caller reports itself (cve_triage.ledger: the triggers it checks)."""
    user, bad = agent_problems(conn)
    bad = [b for b in bad if b not in reported_apart]
    if bad:
        raise SystemExit(
            f"refusing to start: role {user!r} breaks least privilege ({', '.join(bad)}). "
            "Connect as the dedicated agent role (CVE_AGENT_USER), never as the owner; "
            "grants: db/migrations/002_cve_agent_role.sql (and 003-008)."
        )
    return user


def risk_owner_problems(conn: Any) -> tuple[str, list[str]]:
    """The same check for the login that decides (cve_triage.decide): `privilege_problems`, no
    UPDATE on any cve table, no INSERT on `run_id` or `recorded_by`, and no SET ROLE in between.
    Raises MissingMigration first if the role has no rights here: without 008 the shared check
    itself would fail on the schema."""
    with conn.cursor() as cur:
        cur.execute(SESSION_SQL)
        database, same_user, usage = cur.fetchone()
        may_insert = insert_columns(cur)
    if not usage or "recorded_by" not in may_insert or not may_insert["actor"]:
        raise MissingMigration(database)
    user, bad = privilege_problems(conn, no_update=None)
    bad += [
        f"INSERT on cve.finding_events.{c}"
        for c in ("run_id", "recorded_by")
        if may_insert[c]
    ]
    if not same_user:
        bad.append("session_user and current_user differ")
    return user, bad


def mark_digest_delivered(conn: Any, run_id: int) -> None:
    """Set cve.digests.delivered_at; cve_agent may UPDATE only this column (002_cve_agent_role.sql).
    Module-level so the weekly job and `notify --retry` can use it on their own connection."""
    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE cve.digests SET delivered_at = now() WHERE run_id = %s AND delivered_at IS NULL",
            (run_id,),
        )


def mark_watch_delivered(conn: Any, report_id: int) -> None:
    """Set cve.watch_reports.delivered_at (migration 009). Only a notification of the kind `watch` leads
    here, so a job on a database without that table never touches it."""
    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE cve.watch_reports SET delivered_at = now() WHERE id = %s AND delivered_at IS NULL",
            (report_id,),
        )


ANALYSIS_COLUMNS = (
    "run_id",
    "cve_id",
    "host_id",
    "rule_priority",
    "final_priority",
    "rationale",
    "recommended_action",
    "evidence",
    "guard_result",
    "needs_review",
    "model",
    "prompt_version",
    "langsmith_run_id",
    "embedding",
)


PAIR_STATE_COLUMNS = (
    "analysis_id",
    "cve_id",
    "host_id",
    "status",
    "final_priority",
    "rule_priority",
    "guard_result",
    "needs_review",
    "deferred",
    "route",
    "cvss",
    "kev",
    "created_at",
    "retired_at",
    "retire_reason",
)
DECISION_COLUMNS = (
    "id",
    "cve_id",
    "host_id",
    "reason",
    "actor",
    "rationale",
    "valid_until",
    "created_at",
    "recorded_by",
)
HISTORY_ANALYSIS_COLUMNS = (
    "id",
    "run_id",
    "created_at",
    "final_priority",
    "rule_priority",
    "guard_result",
    "langsmith_trace",
    "tier",
)
ANALYSIS_RECORD_COLUMNS = (
    "id",
    "cve_id",
    "host_id",
    "final_priority",
    "rule_priority",
    "guard_result",
    "needs_review",
    "model",
    "prompt_version",
    "cpes",
    "tier",
    "approval_event_id",
)
CVE_FACT_COLUMNS = ("cve_id", "cvss", "kev_added", "updated_at")
RECALL_COLUMNS = (
    "analysis_id",
    "cve_id",
    "host_id",
    "final_priority",
    "rule_priority",
    "guard_result",
    "rationale",
    "date",
    "similarity",
    "tier",
)
HISTORY_EVENT_COLUMNS = (
    "id",
    "run_id",
    "event",
    "reason",
    "actor",
    "rationale",
    "valid_until",
    "created_at",
    "recorded_by",
)


def open_agent_store() -> PostgresStore:
    """The agent's own Postgres connection with the same checks as the triage job: agent
    credentials first, then least privilege. Exits loudly (SystemExit) if either fails."""
    require_agent_credentials()
    store = PostgresStore()
    try:
        require_least_privilege(store.conn)
    except SystemExit:
        store.close()
        raise
    return store


class PostgresStore:
    """Each method commits on its own, so a crash leaves a consistent, inspectable state.
    With an open connection (`conn`) the caller owns it: inside its transaction each method is a savepoint."""

    def __init__(self, conninfo: str | None = None, conn: Any = None):
        import psycopg  # imported here so the offline tests need no database driver

        self._psycopg = psycopg
        # autocommit: every `with conn.transaction()` below is a real, self-contained transaction
        self.conn = conn or psycopg.connect(
            conninfo if conninfo is not None else os.getenv("DATABASE_URL", ""),
            autocommit=True,
        )

    def close(self) -> None:
        self.conn.close()

    def last_ok_window_end(self) -> datetime | None:
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute("SELECT max(window_end) FROM cve.runs WHERE status = 'ok'")
            row = cur.fetchone()
            assert row is not None  # an aggregate always returns one row
            return row[0]

    def start_run(self, window_start: datetime, window_end: datetime) -> int:
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                "INSERT INTO cve.runs (window_start, window_end) VALUES (%s, %s) RETURNING id",
                (window_start, window_end),
            )
            row = cur.fetchone()
            assert row is not None  # INSERT ... RETURNING returns the new row
            return row[0]

    def save_cves(self, cves: list[tuple[NormalizedCve, dict[str, Any]]]) -> int:
        """Upsert; an older NVD version never overwrites a newer one."""
        from psycopg.types.json import Jsonb

        rows = [
            (
                n.cve_id,
                n.published,
                n.last_modified,
                n.cvss.score if n.cvss else None,
                n.cvss.vector if n.cvss else None,
                n.cvss.version if n.cvss else None,
                n.cvss.severity if n.cvss else None,
                n.cwe,
                n.kev_added,
                n.description,
                Jsonb(raw),
            )
            for n, raw in cves
        ]
        if not rows:
            return 0
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO cve.cves (cve_id, published, last_modified, cvss_score, cvss_vector,
                                      cvss_version, severity, cwe, kev_added, description, raw)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (cve_id) DO UPDATE SET
                    published = EXCLUDED.published,
                    last_modified = EXCLUDED.last_modified,
                    cvss_score = EXCLUDED.cvss_score,
                    cvss_vector = EXCLUDED.cvss_vector,
                    cvss_version = EXCLUDED.cvss_version,
                    severity = EXCLUDED.severity,
                    cwe = EXCLUDED.cwe,
                    kev_added = EXCLUDED.kev_added,
                    description = EXCLUDED.description,
                    raw = EXCLUDED.raw,
                    updated_at = now()
                WHERE cve.cves.last_modified IS NULL
                   OR EXCLUDED.last_modified >= cve.cves.last_modified
                """,
                rows,
            )
        return len(rows)

    def save_matches(self, run_id: int, matches: list[MatchResult]) -> int:
        from psycopg.types.json import Jsonb

        if not matches:
            return 0
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO cve.matches (run_id, cve_id, host_id, cpe, result, match_detail)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (run_id, cve_id, host_id, cpe) DO NOTHING
                """,
                [
                    (run_id, m.cve_id, m.host_id, m.cpe, m.result, Jsonb(m.detail))
                    for m in matches
                ],
            )
        return len(matches)

    def finish_run(
        self,
        run_id: int,
        *,
        status: str,
        cves_fetched: int | None = None,
        matches_found: int | None = None,
        langsmith_trace: str | None = None,
        error: str | None = None,
        cost_usd: float | None = None,
    ) -> None:
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                """
                UPDATE cve.runs SET finished_at = now(), status = %s,
                    cves_fetched = COALESCE(%s, cves_fetched),
                    matches_found = COALESCE(%s, matches_found),
                    langsmith_trace = COALESCE(%s, langsmith_trace),
                    cost_usd = COALESCE(%s, cost_usd),
                    error = %s
                WHERE id = %s
                """,
                (
                    status,
                    cves_fetched,
                    matches_found,
                    langsmith_trace,
                    cost_usd,
                    error,
                    run_id,
                ),
            )

    def latest_fingerprints(self, keys):
        """Fingerprint of the newest analysis per (cve_id, host_id).

        If that analysis failed at the model (API error, quota, timeout), or left a CVE in CISA KEV
        below P1 (PROJ-12), the fingerprint is marked deferred so the pair is assessed again the
        next time it appears. A pair with a
        finding event from a later run than its newest analysis (retired, or reopened and not
        assessed since) has no fingerprint: it is assessed as new."""
        if not keys:
            return {}
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                """
                WITH latest AS (
                    SELECT DISTINCT ON (a.cve_id, a.host_id) a.cve_id, a.host_id, a.run_id,
                           CASE WHEN a.evidence->>'model_error' IS NOT NULL   -- model call failed: retry later
                                  OR (a.evidence->'fingerprint'->>'kev' IS NOT NULL
                                      AND a.final_priority <> 'P1')           -- KEV below P1: repair
                                THEN a.evidence->'fingerprint' || '{"deferred": true}'::jsonb
                                ELSE a.evidence->'fingerprint' END AS fp
                    FROM cve.analyses a
                    JOIN unnest(%s::text[], %s::text[]) AS k(cve_id, host_id)
                      ON a.cve_id = k.cve_id AND a.host_id = k.host_id
                    ORDER BY a.cve_id, a.host_id, a.created_at DESC, a.id DESC)
                SELECT l.cve_id, l.host_id, l.fp FROM latest l
                 WHERE NOT EXISTS (SELECT 1 FROM cve.finding_events e
                                    WHERE e.cve_id = l.cve_id AND e.host_id = l.host_id
                                      AND e.event IN ('retired', 'reopened')
                                      AND e.run_id > l.run_id)
                """,
                ([c for c, _ in keys], [h for _, h in keys]),
            )
            return {(c, h): fp for c, h, fp in cur.fetchall()}

    def deferred_backlog(self):
        """Open (CVE, host) pairs whose newest analysis is deferred (over the cap) or failed at the
        model, read from cve.current_findings, in the order the deferred pass works them: KEV first,
        then highest CVSS, then oldest. Retired pairs are not in it."""
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT f.cve_id, f.host_id, f.created_at, c.raw, f.kev, f.cvss
                  FROM cve.current_findings f JOIN cve.cves c USING (cve_id)
                 WHERE f.status = 'open' AND f.deferred
                 ORDER BY f.kev DESC, f.cvss DESC NULLS LAST, f.created_at, f.cve_id, f.host_id
                """
            )
            return [
                {
                    "cve_id": c,
                    "host_id": h,
                    "deferred_at": t,
                    "raw": raw,
                    "kev": kev,
                    "cvss": cvss,
                }
                for c, h, t, raw, kev, cvss in cur.fetchall()
            ]

    def findings_for_reconcile(self):
        """Every pair (open and retired) from cve.current_findings with the fingerprint of its
        newest analysis, and `pending`: a finding event from a later run than that analysis (an
        open pair with it was reopened but not assessed yet, e.g. the run failed after merge).
        `kev_below_p1`: an open pair whose newest analysis has a KEV date in its fingerprint and a
        final priority other than P1 (PROJ-12).
        `cpes`: the CPE names that analysis matched, None if it has none stored (PROJ-22).
        No raw CVE JSON: reconcile reads it in batches via cve_records."""
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT f.cve_id, f.host_id, f.status, a.evidence->'fingerprint',
                       EXISTS (SELECT 1 FROM cve.finding_events e
                                WHERE e.cve_id = f.cve_id AND e.host_id = f.host_id
                                  AND e.event IN ('retired', 'reopened')
                                  AND e.run_id > a.run_id),
                       f.status = 'open' AND a.final_priority <> 'P1'
                         AND a.evidence->'fingerprint'->>'kev' IS NOT NULL,
                       a.evidence->'cpes'
                  FROM cve.current_findings f JOIN cve.analyses a ON a.id = f.analysis_id
                 ORDER BY f.cve_id, f.host_id
                """
            )
            return [
                {
                    "cve_id": c,
                    "host_id": h,
                    "status": st,
                    "fingerprint": fp,
                    "pending": pending,
                    "kev_below_p1": kev_below_p1,
                    "cpes": cpes,
                }
                for c, h, st, fp, pending, kev_below_p1, cpes in cur.fetchall()
            ]

    def cve_records(self, cve_ids):
        """Raw NVD records for a batch of CVE ids (missing ids are left out)."""
        if not cve_ids:
            return {}
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                "SELECT cve_id, raw FROM cve.cves WHERE cve_id = ANY(%s::text[])",
                (list(cve_ids),),
            )
            return {c: raw for c, raw in cur.fetchall()}

    def save_finding_events(self, run_id, events):
        """All events of one run in one transaction (append-only table, migration 005)."""
        from psycopg.types.json import Jsonb

        if not events:
            return 0
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO cve.finding_events (run_id, cve_id, host_id, event, reason, detail)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                [
                    (
                        run_id,
                        e["cve_id"],
                        e["host_id"],
                        e["event"],
                        e["reason"],
                        Jsonb(e.get("detail") or {}),
                    )
                    for e in events
                ],
            )
        return len(events)

    # ------------------------------------------------------------ decisions (PROJ-8)

    def pair_state(self, cve_id, host_id):
        """The pair's row in cve.current_findings (latest analysis, CVSS / KEV from cve.cves,
        status open | retired), or None if the pair has no analysis."""
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                f"SELECT {', '.join(PAIR_STATE_COLUMNS)} FROM cve.current_findings "
                "WHERE cve_id = %s AND host_id = %s",
                (cve_id, host_id),
            )
            row = cur.fetchone()
            return None if row is None else dict(zip(PAIR_STATE_COLUMNS, row))

    def current_decision(self, cve_id, host_id):
        """The pair's latest risk decision (cve.current_decisions: risk_accepted or
        acceptance_revoked; an approval never counts, migration 007), or None. The view keeps the
        columns of 006, so the login comes from the event itself."""
        columns = ", ".join(
            f"{'e' if c == 'recorded_by' else 'd'}.{c}" for c in DECISION_COLUMNS
        )
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                f"SELECT {columns} FROM cve.current_decisions d "
                "JOIN cve.finding_events e ON e.id = d.id "
                "WHERE d.cve_id = %s AND d.host_id = %s",
                (cve_id, host_id),
            )
            row = cur.fetchone()
            return None if row is None else dict(zip(DECISION_COLUMNS, row))

    def save_decision(self, row):
        """One decision event; returns its id. `run_id` and `recorded_by` are not named: the role
        may not insert them, and the database fills in the login (migration 008)."""
        from psycopg.types.json import Jsonb

        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO cve.finding_events
                       (cve_id, host_id, event, reason, actor, rationale, valid_until)
                VALUES (%s, %s, 'decision', %s, %s, %s, %s) RETURNING id
                """,
                (
                    row["cve_id"],
                    row["host_id"],
                    row["reason"],
                    row["actor"],
                    Jsonb(row["rationale"]),
                    row["valid_until"],
                ),
            )
            new = cur.fetchone()
            assert new is not None  # INSERT ... RETURNING returns the new row
            return new[0]

    def pair_history(self, cve_id, host_id):
        """Every analysis (with its run's trace URL) and every finding event of one pair, by id."""
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT a.id, a.run_id, a.created_at, a.final_priority, a.rule_priority,
                       a.guard_result, r.langsmith_trace, t.tier
                  FROM cve.analyses a LEFT JOIN cve.runs r ON r.id = a.run_id
                  JOIN cve.analysis_tiers t ON t.analysis_id = a.id
                 WHERE a.cve_id = %s AND a.host_id = %s ORDER BY a.id
                """,
                (cve_id, host_id),
            )
            analyses = [dict(zip(HISTORY_ANALYSIS_COLUMNS, r)) for r in cur.fetchall()]
            cur.execute(
                f"SELECT {', '.join(HISTORY_EVENT_COLUMNS)} FROM cve.finding_events "
                "WHERE cve_id = %s AND host_id = %s ORDER BY id",
                (cve_id, host_id),
            )
            events = [dict(zip(HISTORY_EVENT_COLUMNS, r)) for r in cur.fetchall()]
        return {"analyses": analyses, "events": events}

    def analysis_record(self, analysis_id):
        """One analysis with its trust tier (cve.analysis_tiers), or None."""
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT a.id, a.cve_id, a.host_id, a.final_priority, a.rule_priority,
                       a.guard_result, a.needs_review, a.model, a.prompt_version,
                       a.evidence->'cpes', t.tier, t.approval_event_id
                  FROM cve.analyses a JOIN cve.analysis_tiers t ON t.analysis_id = a.id
                 WHERE a.id = %s
                """,
                (analysis_id,),
            )
            row = cur.fetchone()
            return None if row is None else dict(zip(ANALYSIS_RECORD_COLUMNS, row))

    # ------------------------------------------------------------ evidence pack (PROJ-31)

    def last_ok_run(self):
        """Id and window_end of the newest successful run, or None. At the same time the highest id."""
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                "SELECT id, window_end FROM cve.runs WHERE status = 'ok' "
                "ORDER BY window_end DESC, id DESC LIMIT 1"
            )
            row = cur.fetchone()
            return None if row is None else {"id": row[0], "window_end": row[1]}

    def cve_facts(self, cve_id):
        """The stored CVE facts an acceptance depends on, or None if the CVE is not stored."""
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                "SELECT cve_id, cvss_score::float, kev_added, updated_at "
                "FROM cve.cves WHERE cve_id = %s",
                (cve_id,),
            )
            row = cur.fetchone()
            return None if row is None else dict(zip(CVE_FACT_COLUMNS, row))

    def recall(
        self,
        embedding,
        k,
        exclude_run_id,
        exclude_pair=None,
        tiers=DEFAULT_TIERS,
        order=DEFAULT_ORDER,
    ):
        """Top-k similar earlier analyses whose trust tier is in `tiers` (PROJ-9). Guard-rejected
        rows never come back, flagged rows only when approved, patch-bundle rows never (PROJ-11).
        Every filter, and `exclude_pair`
        (cve_id, host_id; eval freeze), runs inside the query, before the limit.
        `order` approved_first (PROJ-10) fetches the top 2 * k allowed rows, then `order_recall`."""
        window = k if order == SIMILARITY else 2 * k
        pair_cve, pair_host = exclude_pair or (None, None)
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT a.id, a.cve_id, a.host_id, a.final_priority, a.rule_priority,
                       a.guard_result, left(a.rationale, 400), a.created_at::date::text,
                       round((1 - (a.embedding <=> %s::vector))::numeric, 3)::float, t.tier
                FROM cve.analyses a JOIN cve.analysis_tiers t ON t.analysis_id = a.id
                WHERE a.embedding IS NOT NULL AND a.run_id <> %s
                  AND (a.cve_id, a.host_id) IS DISTINCT FROM (%s::text, %s::text)
                  AND t.tier = ANY(%s::text[])
                  AND a.evidence->>'route' IS DISTINCT FROM 'bundle'
                  AND a.guard_result <> 'rejected'
                  AND (NOT a.needs_review OR t.tier = 'approved')
                ORDER BY a.embedding <=> %s::vector
                LIMIT %s
                """,
                (
                    _vec(embedding),
                    exclude_run_id,
                    pair_cve,
                    pair_host,
                    list(tiers),
                    _vec(embedding),
                    window,
                ),
            )
            rows = [dict(zip(RECALL_COLUMNS, r)) for r in cur.fetchall()]
        return order_recall(rows, order, k)

    def cve_record(self, cve_id):
        """Raw NVD record from the CVE cache (cve.cves.raw), or None if the CVE is not stored."""
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute("SELECT raw FROM cve.cves WHERE cve_id = %s", (cve_id,))
            row = cur.fetchone()
            return None if row is None else row[0]

    def save_analyses(self, rows):
        from psycopg.types.json import Jsonb

        if not rows:
            return 0
        placeholders = ", ".join(
            "%s::vector" if c == "embedding" else "%s" for c in ANALYSIS_COLUMNS
        )
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.executemany(
                f"INSERT INTO cve.analyses ({', '.join(ANALYSIS_COLUMNS)}) VALUES ({placeholders})",
                [
                    tuple(
                        Jsonb(r[c])
                        if c == "evidence"
                        else _vec(r[c])
                        if c == "embedding"
                        else r[c]
                        for c in ANALYSIS_COLUMNS
                    )
                    for r in rows
                ],
            )
        return len(rows)

    def save_digest(self, run_id, markdown):
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(
                "INSERT INTO cve.digests (run_id, markdown) VALUES (%s, %s)",
                (run_id, markdown),
            )

    def mark_digest_delivered(self, run_id):
        mark_digest_delivered(self.conn, run_id)


def _kev_below_p1(analysis: dict[str, Any]) -> bool:
    """The analysis saw a KEV date and is not P1 (the SQL of PostgresStore says the same)."""
    fp = analysis["evidence"].get("fingerprint") or {}
    return fp.get("kev") is not None and analysis["final_priority"] != "P1"


class MemoryStore:
    """In-memory Store for offline tests."""

    def __init__(self, last_end: datetime | None = None):
        self.last_end = last_end
        self.runs: dict[int, dict[str, Any]] = {}
        self.cves: dict[str, tuple[NormalizedCve, dict[str, Any]]] = {}
        self.matches: list[tuple[int, MatchResult]] = []
        self.analyses: list[dict[str, Any]] = []
        self.digests: dict[int, str] = {}
        self.delivered: set[int] = set()
        self.finding_events: list[dict[str, Any]] = []
        self._clock: datetime | None = None

    def _now(self) -> datetime:
        """Wall-clock time, strictly increasing per store (orders rows like created_at)."""
        now = datetime.now(UTC)
        if self._clock is not None and now <= self._clock:
            now = self._clock + timedelta(microseconds=1)
        self._clock = now
        return now

    def _state_events(self) -> list[dict[str, Any]]:
        return [e for e in self.finding_events if e["event"] in STATE_EVENTS]

    def last_ok_window_end(self) -> datetime | None:
        ends = [r["window_end"] for r in self.runs.values() if r["status"] == "ok"]
        return max(ends) if ends else self.last_end

    def start_run(self, window_start: datetime, window_end: datetime) -> int:
        rid = len(self.runs) + 1
        self.runs[rid] = {
            "window_start": window_start,
            "window_end": window_end,
            "status": "running",
        }
        return rid

    def save_cves(self, cves):
        for n, raw in cves:
            self.cves[n.cve_id] = (n, raw)
        return len(cves)

    def save_matches(self, run_id, matches):
        self.matches.extend((run_id, m) for m in matches)
        return len(matches)

    def finish_run(
        self,
        run_id,
        *,
        status,
        cves_fetched=None,
        matches_found=None,
        langsmith_trace=None,
        error=None,
        cost_usd=None,
    ):
        self.runs[run_id].update(
            status=status,
            cves_fetched=cves_fetched,
            matches_found=matches_found,
            langsmith_trace=langsmith_trace,
            error=error,
            cost_usd=cost_usd,
        )

    def current_findings(self) -> dict[tuple[str, str], dict[str, Any]]:
        """Same status rules as cve.findings_as_of (migration 005), as of now: per pair the newest
        analysis, its position (age order) and status open | retired. Retired = the newest event
        is `retired` and comes from a later run than the newest analysis."""
        out: dict[tuple[str, str], dict[str, Any]] = {}
        for i, a in enumerate(self.analyses):  # insertion order = time order
            ev = a["evidence"]
            out[(a["cve_id"], a["host_id"])] = {
                "position": i,
                "analysis": a,
                "deferred": bool(
                    (ev.get("fingerprint") or {}).get("deferred")
                    or ev.get("model_error")
                ),
                "status": "open",
                "retire_reason": None,
            }
        last_event: dict[tuple[str, str], dict[str, Any]] = {}
        for e in self._state_events():
            last_event[(e["cve_id"], e["host_id"])] = e
        for k, f in out.items():
            last = last_event.get(k)
            if (
                last
                and last["event"] == "retired"
                and last["run_id"] > f["analysis"]["run_id"]
            ):
                f["status"], f["retire_reason"] = "retired", last["reason"]
        return out

    def latest_fingerprints(self, keys):
        wanted, out = set(keys), {}
        for a in self.analyses:  # insertion order = time order
            k = (a["cve_id"], a["host_id"])
            if k in wanted:
                fp = a["evidence"]["fingerprint"]
                again = a["evidence"].get("model_error") or _kev_below_p1(a)
                out[k] = {**fp, "deferred": True} if again else fp
        current = self.current_findings()
        for (
            e
        ) in self._state_events():  # an event after the newest analysis: assess as new
            k = (e["cve_id"], e["host_id"])
            if k in out and e["run_id"] > current[k]["analysis"]["run_id"]:
                del out[k]
        return out

    def findings_for_reconcile(self):
        newest_event: dict[tuple[str, str], int] = {}
        for e in self._state_events():
            k = (e["cve_id"], e["host_id"])
            newest_event[k] = max(newest_event.get(k, 0), e["run_id"])
        return [
            {
                "cve_id": c,
                "host_id": h,
                "status": f["status"],
                "fingerprint": f["analysis"]["evidence"].get("fingerprint"),
                "pending": newest_event.get((c, h), 0) > f["analysis"]["run_id"],
                "kev_below_p1": f["status"] == "open" and _kev_below_p1(f["analysis"]),
                "cpes": f["analysis"]["evidence"].get("cpes"),
            }
            for (c, h), f in sorted(self.current_findings().items())
        ]

    def cve_records(self, cve_ids):
        return {c: self.cves[c][1] for c in cve_ids if c in self.cves}

    def save_finding_events(self, run_id, events):
        for e in events:
            self.finding_events.append(
                {
                    "id": len(self.finding_events) + 1,
                    "run_id": run_id,
                    "cve_id": e["cve_id"],
                    "host_id": e["host_id"],
                    "event": e["event"],
                    "reason": e["reason"],
                    "detail": dict(e.get("detail") or {}),
                    "actor": None,
                    "rationale": None,
                    "valid_until": None,
                    "created_at": self._now(),
                    "recorded_by": "cve_agent",
                }
            )
        return len(events)

    def pair_state(self, cve_id, host_id):
        f = self.current_findings().get((cve_id, host_id))
        if f is None:
            return None
        a, (n, _) = f["analysis"], self.cves[cve_id]
        retired = f["status"] == "retired"
        last_retire = [
            e
            for e in self._state_events()
            if (e["cve_id"], e["host_id"]) == (cve_id, host_id)
        ]
        return {
            "analysis_id": f["position"] + 1,
            "cve_id": cve_id,
            "host_id": host_id,
            "status": f["status"],
            "final_priority": a["final_priority"],
            "rule_priority": a["rule_priority"],
            "guard_result": a["guard_result"],
            "needs_review": bool(a.get("needs_review")),
            "deferred": f["deferred"],
            "route": (a.get("evidence") or {}).get("route", "llm"),
            "cvss": n.cvss.score if n.cvss else None,
            "kev": n.kev_added is not None,
            "created_at": a.get("created_at"),
            "retired_at": last_retire[-1]["created_at"] if retired else None,
            "retire_reason": f["retire_reason"],
        }

    def approvals(self) -> dict[int, int]:
        """analysis id -> id of the approval event naming it (first one wins)."""
        out: dict[int, int] = {}
        for e in self.finding_events:
            if e["event"] == DECISION and e["reason"] == APPROVAL:
                out.setdefault(int(e["rationale"]["analysis_id"]), e["id"])
        return out

    def tier(self, position: int, approvals: dict[int, int] | None = None) -> str:
        """Trust tier of the analysis at `position` (its id is position + 1)."""
        approvals = self.approvals() if approvals is None else approvals
        return tier_of(self.analyses[position].get("model"), position + 1 in approvals)

    def analysis_record(self, analysis_id):
        if not isinstance(analysis_id, int) or not 1 <= analysis_id <= len(
            self.analyses
        ):
            return None
        a, approvals = self.analyses[analysis_id - 1], self.approvals()
        return {
            "id": analysis_id,
            "cve_id": a["cve_id"],
            "host_id": a["host_id"],
            "final_priority": a["final_priority"],
            "rule_priority": a["rule_priority"],
            "guard_result": a["guard_result"],
            "needs_review": bool(a.get("needs_review")),
            "model": a.get("model"),
            "prompt_version": a.get("prompt_version"),
            "cpes": (a.get("evidence") or {}).get("cpes"),
            "tier": self.tier(analysis_id - 1, approvals),
            "approval_event_id": approvals.get(analysis_id),
        }

    def last_ok_run(self):
        ok = [
            (r["window_end"], i)
            for i, r in self.runs.items()
            if r.get("status") == "ok"
        ]
        return {"id": max(ok)[1], "window_end": max(ok)[0]} if ok else None

    def cve_facts(self, cve_id):
        if cve_id not in self.cves:
            return None
        n, _ = self.cves[cve_id]
        return {
            "cve_id": cve_id,
            "cvss": n.cvss.score if n.cvss else None,
            "kev_added": n.kev_added,
            "updated_at": None,
        }

    def current_decision(self, cve_id, host_id):
        mine = [
            e
            for e in self.finding_events
            if e["event"] == DECISION
            and e["reason"] in RISK_REASONS
            and (e["cve_id"], e["host_id"]) == (cve_id, host_id)
        ]
        if not mine:
            return None
        return {k: mine[-1][k] for k in DECISION_COLUMNS}

    def save_decision(self, row):
        new = {
            "id": len(self.finding_events) + 1,
            "run_id": None,
            "cve_id": row["cve_id"],
            "host_id": row["host_id"],
            "event": DECISION,
            "reason": row["reason"],
            "detail": {},
            "actor": row["actor"],
            "rationale": json.loads(
                json.dumps(row["rationale"])
            ),  # stored as JSON, like jsonb
            "valid_until": row["valid_until"],
            "created_at": self._now(),
            "recorded_by": RISK_OWNER,
        }
        self.finding_events.append(new)
        return new["id"]

    def pair_history(self, cve_id, host_id):
        approvals = self.approvals()
        analyses = [
            {
                "id": i + 1,
                "run_id": a["run_id"],
                "created_at": a.get("created_at"),
                "final_priority": a["final_priority"],
                "rule_priority": a["rule_priority"],
                "guard_result": a["guard_result"],
                "langsmith_trace": self.runs.get(a["run_id"], {}).get(
                    "langsmith_trace"
                ),
                "tier": self.tier(i, approvals),
            }
            for i, a in enumerate(self.analyses)
            if (a["cve_id"], a["host_id"]) == (cve_id, host_id)
        ]
        events = [
            {k: e[k] for k in HISTORY_EVENT_COLUMNS}
            for e in self.finding_events
            if (e["cve_id"], e["host_id"]) == (cve_id, host_id)
        ]
        return {"analyses": analyses, "events": events}

    def deferred_backlog(self):
        out = []
        for (c, h), f in self.current_findings().items():
            i = f["position"]
            if f["status"] == "open" and f["deferred"]:
                n, raw = self.cves[c]
                out.append(
                    {
                        "cve_id": c,
                        "host_id": h,
                        "deferred_at": i,
                        "raw": raw,
                        "kev": bool(n.kev_added),
                        "cvss": n.cvss.score if n.cvss else None,
                    }
                )
        out.sort(
            key=lambda r: (
                not r["kev"],
                r["cvss"] is None,
                -(r["cvss"] or 0),
                r["deferred_at"],
                r["cve_id"],
                r["host_id"],
            )
        )
        return out

    def recall(
        self,
        embedding,
        k,
        exclude_run_id,
        exclude_pair=None,
        tiers=DEFAULT_TIERS,
        order=DEFAULT_ORDER,
    ):
        def cos(a, b):
            num = sum(x * y for x, y in zip(a, b))
            den = (sum(x * x for x in a) ** 0.5) * (sum(y * y for y in b) ** 0.5)
            return num / den if den else 0.0

        approvals = self.approvals()
        rows = [
            {
                "analysis_id": i + 1,
                "cve_id": a["cve_id"],
                "host_id": a["host_id"],
                "final_priority": a["final_priority"],
                "rule_priority": a["rule_priority"],
                "guard_result": a["guard_result"],
                "needs_review": bool(a.get("needs_review")),
                "rationale": a["rationale"][:400],
                "similarity": round(cos(embedding, a["embedding"]), 3),
                "tier": self.tier(i, approvals),
                "_sim": cos(embedding, a["embedding"]),
            }
            for i, a in enumerate(self.analyses)
            if a["embedding"] is not None
            and a["run_id"] != exclude_run_id
            and (a["cve_id"], a["host_id"]) != exclude_pair
            and (a.get("evidence") or {}).get("route") != "bundle"
        ]
        rows = filter_recall(
            rows, tiers
        )  # same rule as the Postgres query, before the limit
        rows.sort(key=lambda r: -r["_sim"])
        window = k if order == SIMILARITY else 2 * k  # as the Postgres store
        return order_recall(
            [
                {key: v for key, v in r.items() if key not in ("_sim", "needs_review")}
                for r in rows[:window]
            ],
            order,
            k,
        )

    def cve_record(self, cve_id):
        hit = self.cves.get(cve_id)
        return None if hit is None else hit[1]

    def save_analyses(self, rows):
        self.analyses.extend({"created_at": self._now(), **r} for r in rows)
        return len(rows)

    def save_digest(self, run_id, markdown):
        self.digests[run_id] = markdown

    def mark_digest_delivered(self, run_id):
        self.delivered.add(run_id)
