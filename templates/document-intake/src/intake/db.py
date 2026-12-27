"""The two stores in Postgres (schema `intake`, db/) and the check of their roles.

Every call opens its own connection. That is cheap here, and a restart of the database needs no special
care. What belongs together (document and proposal, decision and release) is one transaction."""

from __future__ import annotations

import os
from collections.abc import Callable
from contextlib import AbstractContextManager
from datetime import datetime
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from intake.dates import BERLIN
from intake.documents import Refused
from intake.mode import DEMO, Mode
from intake.store import (
    APPROVE,
    Decision,
    History,
    Measured,
    NewProposal,
    Proposal,
    RefusedDecision,
    RefusedRow,
)

WORKER, REVIEW = "worker", "review"
Connect = Callable[[], AbstractContextManager[Any]]

PRIVILEGE_FLAGS = (
    "superuser",
    "createrole",
    "createdb",
    "bypassrls",
    "member_of_another_role",
    "owns_database",
    "owns_schema",
    "create_on_database",
    "create_on_schema",
)
PRIVILEGE_SQL = """
SELECT current_user::text, n.oid IS NOT NULL,
       r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolbypassrls,
       EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid),
       pg_has_role(current_user, d.datdba, 'MEMBER'),
       coalesce(pg_has_role(current_user, n.nspowner, 'MEMBER'), false),
       has_database_privilege(current_database(), 'CREATE'),
       coalesce(has_schema_privilege(n.oid, 'CREATE'), false)
  FROM pg_roles r
  JOIN pg_database d ON d.datname = current_database()
  LEFT JOIN pg_namespace n ON n.nspname = 'intake'
 WHERE r.rolname = current_user
"""
TABLES_SQL = """
SELECT c.relname::text,
       pg_has_role(current_user, c.relowner, 'MEMBER'),
       has_any_column_privilege(c.oid, 'INSERT'),
       has_any_column_privilege(c.oid, 'UPDATE'),
       has_table_privilege(c.oid, 'DELETE'),
       has_table_privilege(c.oid, 'TRUNCATE'),
       has_table_privilege(c.oid, 'TRIGGER')
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'intake' AND c.relkind IN ('r', 'p')
 ORDER BY 1
"""
TRIGGER_SQL = """
SELECT c.relname::text || '.' || t.tgname::text
  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'intake' AND t.tgenabled IN ('O', 'A') AND NOT t.tgisinternal
"""
TABLES = (
    "documents",
    "refused_files",
    "proposals",
    "decisions",
    "releases",
    "events",
)
MAY_INSERT = {
    WORKER: {"documents", "refused_files", "proposals"},
    REVIEW: {"decisions", "releases", "events"},
}
TRIGGERS = {f"{t}.{name}" for t in TABLES for name in ("append_only", "no_truncate")}
TRIGGERS |= {"decisions.verdict_fits_step", "releases.require_approval"}
MAX_FLAWS_SHOWN = 8


def connect() -> Any:
    """With the PG* variables of the program. The caller closes it (`with`)."""
    try:
        return psycopg.connect("", autocommit=True, connect_timeout=10)
    except psycopg.OperationalError:
        # without the message of the driver: it names host and user
        raise psycopg.OperationalError("no connection to the database") from None


def start(program: str, mode: Mode) -> Connect:
    """Check the role once, then hand out connections. Every flaw stops the program."""
    if not os.getenv("PGUSER") or not os.getenv("PGPASSWORD"):
        raise SystemExit("error: no database credentials, start it with ./intake.sh")
    try:
        with connect() as conn:
            require_least_privilege(conn, program, mode)
    except psycopg.OperationalError as exc:
        raise SystemExit(f"error: {exc}") from None
    return connect


def require_least_privilege(conn: Any, program: str, mode: Mode = DEMO) -> str:
    """Refuse the owner and any role with a right that this program must not have."""
    user, has_schema, *flags = conn.execute(PRIVILEGE_SQL).fetchone()
    if not has_schema:
        raise SystemExit(f"error: the schema intake is missing, run {mode.start}")
    bad = [name for name, on in zip(PRIVILEGE_FLAGS, flags) if on]
    for table, owns, insert, update, delete, truncate, trigger in conn.execute(
        TABLES_SQL
    ).fetchall():
        bad += [
            f"{name} on {table}"
            for name, on in (
                ("ownership", owns),
                ("INSERT", insert and table not in MAY_INSERT[program]),
                ("UPDATE", update),
                ("DELETE", delete),
                ("TRUNCATE", truncate),
                ("TRIGGER", trigger),
            )
            if on
        ]
    enabled = {name for (name,) in conn.execute(TRIGGER_SQL).fetchall()}
    bad += [f"trigger {t} missing or disabled" for t in sorted(TRIGGERS - enabled)]
    if bad:
        if len(bad) > MAX_FLAWS_SHOWN:
            bad = [*bad[:MAX_FLAWS_SHOWN], f"and {len(bad) - MAX_FLAWS_SHOWN} more"]
        raise SystemExit(
            f"error: refusing to start, the database role {user} may do too much "
            f"({'; '.join(bad)})"
        )
    return user


PROPOSAL_SQL = """
SELECT p.id, p.document_sha256, d.name, d.body, p.created_at, p.clock, p.source, p.guard_result,
       p.facts, p.next_step, p.draft, p.hash,
       c.verdict, c.decided_by, c.reason, c.decided_at, c.proposal_hash, r.released_at
  FROM intake.proposals p
  JOIN intake.documents d ON d.sha256 = p.document_sha256
  LEFT JOIN intake.decisions c ON c.proposal_id = p.id
  LEFT JOIN intake.releases r ON r.proposal_id = p.id
"""


def _proposal(row: Any) -> Proposal:
    return Proposal(
        id=row[0],
        document_sha256=row[1],
        document_name=row[2],
        document_text=row[3],
        created_at=row[4],
        clock=row[5].astimezone(BERLIN),  # it comes in the time zone of the session
        source=row[6],
        guard_result=row[7],
        facts=row[8],
        next_step=row[9],
        draft=row[10],
        hash=row[11],
        decision=Decision(row[0], row[16], row[12], row[13], row[14], row[15])
        if row[12]
        else None,
        released_at=row[17],
    )


class _Reads:
    def __init__(self, connect: Connect):
        self._connect = connect

    def proposal(self, proposal_id: int) -> Proposal | None:
        with self._connect() as conn:
            row = conn.execute(
                PROPOSAL_SQL + " WHERE p.id = %s", (proposal_id,)
            ).fetchone()
        return _proposal(row) if row else None


class PostgresWorkerStore(_Reads):
    """What the worker does, as intake_worker."""

    def known(self, hashes: list[str]) -> set[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT sha256 FROM intake.documents WHERE sha256 = ANY(%s)", (hashes,)
            ).fetchall()
        return {r[0] for r in rows}

    def save_refused(self, refused: list[Refused], now: datetime) -> None:
        """The same name with the same reason is stored once, however often the folder is read."""
        with self._connect() as conn, conn.transaction():
            for r in refused:
                conn.execute(
                    "INSERT INTO intake.refused_files (name, reason, seen_at) VALUES (%s, %s, %s) "
                    "ON CONFLICT DO NOTHING",
                    (r.name, r.reason, now),
                )

    def save_proposal(self, p: NewProposal) -> int:
        """Document and proposal: both or neither."""
        with self._connect() as conn, conn.transaction():
            conn.execute(
                "INSERT INTO intake.documents (sha256, name, body, read_at) VALUES (%s, %s, %s, %s)",
                (p.document.sha256, p.document.name, p.document.text, p.created_at),
            )
            return conn.execute(
                "INSERT INTO intake.proposals (document_sha256, created_at, clock, answer, source, "
                "guard_result, guard_reasons, facts, next_step, draft, hash, prompt_version, "
                "input_tokens, output_tokens, trace_id) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
                (
                    p.document.sha256,
                    p.created_at,
                    p.clock,
                    Jsonb(p.answer) if p.answer is not None else None,
                    p.source,
                    p.guard_result,
                    p.guard_reasons,
                    Jsonb(p.facts),
                    p.next_step,
                    p.draft,
                    p.hash,
                    p.prompt_version,
                    p.input_tokens,
                    p.output_tokens,
                    p.trace_id,
                ),
            ).fetchone()[0]

    def open_since(self) -> list[datetime]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT created_at FROM intake.proposals p WHERE NOT EXISTS "
                "(SELECT 1 FROM intake.decisions d WHERE d.proposal_id = p.id) ORDER BY id"
            ).fetchall()
        return [r[0] for r in rows]

    def measured(self) -> list[Measured]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT p.next_step, p.guard_result, p.source, p.input_tokens, p.output_tokens, p.created_at, "
                "d.verdict, d.decided_at FROM intake.proposals p "
                "LEFT JOIN intake.decisions d ON d.proposal_id = p.id ORDER BY p.id"
            ).fetchall()
        return [Measured(*r) for r in rows]

    def history(self, proposal_id: int) -> History | None:
        shown = self.proposal(proposal_id)
        if shown is None:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT answer, guard_reasons, prompt_version, input_tokens, output_tokens, trace_id "
                "FROM intake.proposals WHERE id = %s",
                (proposal_id,),
            ).fetchone()
            events = conn.execute(
                "SELECT proposal_id, verdict, decided_by, problem, created_at FROM intake.events "
                "WHERE proposal_id = %s ORDER BY id",
                (proposal_id,),
            ).fetchall()
        return History(
            shown,
            answer=row[0],
            guard_reasons=row[1],
            prompt_version=row[2],
            input_tokens=row[3],
            output_tokens=row[4],
            trace_id=row[5],
            refused_decisions=[RefusedDecision(*e) for e in events],
        )


class PostgresReviewStore(_Reads):
    """What the review page does, as intake_review."""

    def proposals(self) -> list[Proposal]:
        with self._connect() as conn:
            rows = conn.execute(PROPOSAL_SQL + " ORDER BY p.id").fetchall()
        return [_proposal(r) for r in rows]

    def refused_files(self) -> list[RefusedRow]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT name, reason, seen_at FROM intake.refused_files ORDER BY id"
            ).fetchall()
        return [RefusedRow(*r) for r in rows]

    def save_decision(self, d: Decision) -> bool:
        """Decision and release in one transaction. False: there is a decision already."""
        try:
            with self._connect() as conn, conn.transaction():
                conn.execute(
                    "INSERT INTO intake.decisions (proposal_id, proposal_hash, verdict, decided_by, "
                    "reason, decided_at) VALUES (%s, %s, %s, %s, %s, %s)",
                    (
                        d.proposal_id,
                        d.proposal_hash,
                        d.verdict,
                        d.decided_by,
                        d.reason,
                        d.decided_at,
                    ),
                )
                if d.verdict == APPROVE:
                    conn.execute(
                        "INSERT INTO intake.releases (proposal_id, proposal_hash, released_at) "
                        "VALUES (%s, %s, %s)",
                        (d.proposal_id, d.proposal_hash, d.decided_at),
                    )
        except psycopg.errors.UniqueViolation:
            return False
        return True

    def save_refused_decision(self, r: RefusedDecision) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO intake.events (proposal_id, verdict, decided_by, problem, created_at) "
                "VALUES (%s, %s, %s, %s, %s)",
                (r.proposal_id, r.verdict, r.decided_by, r.problem, r.created_at),
            )
