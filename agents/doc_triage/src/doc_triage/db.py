"""Postgres stores of the two programs (schema `docs`, db/docs/) and the check of their roles.

Each write commits on its own; what belongs together (document, proposal and message; decision and
release) is one transaction."""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any

from doc_triage.intake import Refused
from doc_triage.store import (
    APPROVE,
    DRAFT_SENT,
    EDIT_GIVEN_UP,
    MESSAGE_EDITED,
    REJECT,
    DecisionRow,
    EventRow,
    OpenWork,
    Outgoing,
    Proposal,
    Reviewed,
)

AGENT, APPROVER = "agent", "approver"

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
  LEFT JOIN pg_namespace n ON n.nspname = 'docs'
 WHERE r.rolname = current_user
"""
# Per table: ownership, rights that could change or remove rows, and every column it may update
TABLES_SQL = """
SELECT c.relname::text,
       pg_has_role(current_user, c.relowner, 'MEMBER'),
       has_any_column_privilege(c.oid, 'SELECT'),
       has_any_column_privilege(c.oid, 'INSERT'),
       has_table_privilege(c.oid, 'DELETE'),
       has_table_privilege(c.oid, 'TRUNCATE'),
       has_table_privilege(c.oid, 'TRIGGER'),
       ARRAY(SELECT a.attname::text FROM pg_attribute a
              WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                AND has_column_privilege(c.oid, a.attnum, 'UPDATE'))
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'docs' AND c.relkind IN ('r', 'p')
 ORDER BY 1
"""
TRIGGER_SQL = """
SELECT c.relname::text || '.' || t.tgname::text
  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'docs' AND t.tgenabled IN ('O', 'A') AND NOT t.tgisinternal
"""
TABLES = {
    "runs",
    "documents",
    "proposals",
    "decisions",
    "releases",
    "events",
    "notifications",
}
MAY_READ = {
    AGENT: TABLES,
    APPROVER: {"proposals", "decisions", "releases", "events", "notifications"},
}
MAY_INSERT = {
    AGENT: {"runs", "documents", "proposals", "notifications"},
    APPROVER: {"decisions", "releases", "events"},
}
MAY_UPDATE: dict[str, dict[str, set[str]]] = {
    AGENT: {
        "runs": {"status", "finished_at", "error"},
        "notifications": {
            "status",
            "attempts",
            "last_error",
            "message_id",
            "last_attempt_at",
            "sent_at",
        },
    },
    APPROVER: {},
}
APPEND_ONLY = ("documents", "proposals", "decisions", "releases", "events")
TRIGGERS = {
    f"{t}.{name}" for t in APPEND_ONLY for name in ("append_only", "no_truncate")
}
TRIGGERS.add("releases.require_approval")
MAX_FLAWS_SHOWN = 8


def connect(program: str, read_only: bool = False) -> Any:
    """Connect as the program's own role and check it. `read_only` (dry run, audit): Postgres refuses
    every write."""
    import psycopg

    if not (os.getenv("PGUSER") or "").strip() or not os.getenv("PGPASSWORD"):
        name = f"DOCS_{program.upper()}"
        raise SystemExit(
            f"refusing to start: no database credentials. Set {name}_USER and {name}_PASSWORD in "
            ".env and run ops/create-docs-db.sh"
        )
    conn = psycopg.connect("", autocommit=True, connect_timeout=10)
    try:
        if read_only:
            conn.execute("SET default_transaction_read_only = on")
        require_least_privilege(conn, program)
    except BaseException:
        conn.close()
        raise
    return conn


def require_least_privilege(conn: Any, program: str) -> str:
    """Refuse the owner and any role with a right that this program must not have. Rights in other
    databases are not checked: Postgres lets every role connect to them by default (PUBLIC)."""
    user, has_schema, *flags = conn.execute(PRIVILEGE_SQL).fetchone()
    if not has_schema:
        raise SystemExit(
            "refusing to start: schema docs is missing. Run ops/create-docs-db.sh"
        )
    bad = [name for name, on in zip(PRIVILEGE_FLAGS, flags) if on]
    for table, owns, select, insert, delete, truncate, trigger, columns in conn.execute(
        TABLES_SQL
    ).fetchall():
        bad += [
            f"{name} on docs.{table}"
            for name, on in (
                ("ownership", owns),
                ("SELECT", select and table not in MAY_READ[program]),
                ("INSERT", insert and table not in MAY_INSERT[program]),
                ("DELETE", delete),
                ("TRUNCATE", truncate),
                ("TRIGGER", trigger),
            )
            if on
        ]
        extra = sorted(set(columns) - MAY_UPDATE[program].get(table, set()))
        if extra:
            bad.append(f"UPDATE on docs.{table} ({', '.join(extra)})")
    enabled = {name for (name,) in conn.execute(TRIGGER_SQL).fetchall()}
    bad += [f"trigger docs.{t} missing or disabled" for t in sorted(TRIGGERS - enabled)]
    if bad:
        if len(bad) > MAX_FLAWS_SHOWN:
            bad = [*bad[:MAX_FLAWS_SHOWN], f"and {len(bad) - MAX_FLAWS_SHOWN} more"]
        raise SystemExit(
            f"refusing to start: role {user!r} breaks least privilege ({'; '.join(bad)}). "
            f"Connect as DOCS_{program.upper()}_USER, never as the owner; grants: db/docs/002_roles.sql"
        )
    return user


class PostgresAgentStore:
    """What the triage job does, as docs_agent."""

    def __init__(self, conn: Any):
        self.conn = conn

    def known(self, hashes: list[str]) -> set[str]:
        rows = self.conn.execute(
            "SELECT sha256 FROM docs.documents WHERE sha256 = ANY(%s)", (hashes,)
        ).fetchall()
        return {r[0] for r in rows}

    def start_run(self, now: datetime, refused: list[Refused]) -> int:
        from psycopg.types.json import Jsonb

        listed = [{"name": r.name, "reason": r.reason} for r in refused]
        return self.conn.execute(
            "INSERT INTO docs.runs (started_at, refused) VALUES (%s, %s) RETURNING id",
            (now, Jsonb(listed)),
        ).fetchone()[0]

    def finish_run(
        self, run_id: int, status: str, now: datetime, error: str | None = None
    ) -> None:
        self.conn.execute(
            "UPDATE docs.runs SET status = %s, finished_at = %s, error = %s WHERE id = %s",
            (status, now, error, run_id),
        )

    def next_proposal_id(self) -> int:
        """Taken before rendering: the draft names the id, and the hash covers the draft."""
        return self.conn.execute("SELECT nextval('docs.proposals_id_seq')").fetchone()[
            0
        ]

    def save_proposal(self, run_id: int, p: Proposal, message: str) -> None:
        """Document, proposal and message: all or nothing."""
        from psycopg.types.json import Jsonb

        with self.conn.transaction():
            self.conn.execute(
                "INSERT INTO docs.documents (sha256, run_id, file_name, body, read_at) "
                "VALUES (%s, %s, %s, %s, %s)",
                (
                    p.document.sha256,
                    run_id,
                    p.document.name,
                    p.document.text,
                    p.created_at,
                ),
            )
            self.conn.execute(
                "INSERT INTO docs.proposals (id, document_sha256, model, prompt_version, answer, "
                "guard_result, reasons, facts, next_step, rule, draft, hash, input_tokens, "
                "output_tokens, trace_id, created_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    p.id,
                    p.document.sha256,
                    p.model,
                    p.prompt_version,
                    Jsonb(p.answer) if p.answer is not None else None,
                    p.guard_result,
                    p.reasons,
                    Jsonb(p.facts),
                    p.next_step,
                    p.rule,
                    p.draft,
                    p.hash,
                    p.input_tokens,
                    p.output_tokens,
                    p.trace_id,
                    p.created_at,
                ),
            )
            self.conn.execute(
                "INSERT INTO docs.notifications (proposal_id, message, created_at) VALUES (%s, %s, %s)",
                (p.id, message, p.created_at),
            )

    def pending(self) -> list[Outgoing]:
        rows = self.conn.execute(
            """SELECT n.id, p.id, n.created_at, n.message, d.file_name, d.body, p.draft, p.next_step, p.hash
                 FROM docs.notifications n JOIN docs.proposals p ON p.id = n.proposal_id
                 JOIN docs.documents d ON d.sha256 = p.document_sha256
                WHERE n.status = 'pending' ORDER BY n.id"""
        ).fetchall()
        return [Outgoing(*r) for r in rows]

    def record_send(
        self,
        notification_id: int,
        now: datetime,
        *,
        message_id: int | None = None,
        error: str | None = None,
        give_up: bool = False,
    ) -> None:
        # only a pending row moves; a sent or failed one is final
        where = "WHERE id = %s AND status = 'pending'"
        if give_up:
            self.conn.execute(
                f"UPDATE docs.notifications SET status = 'failed' {where}",
                (notification_id,),
            )
        elif message_id is not None:
            self.conn.execute(
                "UPDATE docs.notifications SET status = 'sent', message_id = %s, "
                f"attempts = attempts + 1, last_attempt_at = %s, sent_at = %s {where}",
                (message_id, now, now, notification_id),
            )
        else:
            self.conn.execute(
                "UPDATE docs.notifications SET last_error = %s, attempts = attempts + 1, "
                f"last_attempt_at = %s {where}",
                (error, now, notification_id),
            )


DECISION_COLUMNS = (
    "d.proposal_id, d.proposal_hash, d.verdict, d.telegram_user_id, d.message_id, d.update_id, "
    "d.decided_at"
)


class PostgresApproverStore:
    """What the approver does, as docs_approver."""

    def __init__(self, conn: Any):
        self.conn = conn

    def seen(self, update_id: int) -> bool:
        return self.conn.execute(
            "SELECT EXISTS (SELECT 1 FROM docs.decisions WHERE update_id = %(u)s) "
            "OR EXISTS (SELECT 1 FROM docs.events WHERE update_id = %(u)s)",
            {"u": update_id},
        ).fetchone()[0]

    def proposal(self, proposal_id: int) -> Reviewed | None:
        row = self.conn.execute(
            """SELECT p.id, p.created_at, p.document_sha256, p.facts, p.next_step, p.draft, p.hash, n.message
                 FROM docs.proposals p JOIN docs.notifications n ON n.proposal_id = p.id
                WHERE p.id = %s""",
            (proposal_id,),
        ).fetchone()
        return Reviewed(*row) if row else None

    def _decision(self, where: str, args: dict[str, Any]) -> DecisionRow | None:
        row = self.conn.execute(
            f"SELECT {DECISION_COLUMNS} FROM docs.decisions d "
            f"JOIN docs.notifications n ON n.proposal_id = d.proposal_id WHERE {where} "
            "ORDER BY d.id LIMIT 1",
            args,
        ).fetchone()
        return DecisionRow(*row) if row else None

    def decision(self, proposal_id: int) -> DecisionRow | None:
        return self._decision("d.proposal_id = %(p)s", {"p": proposal_id})

    def rejection_of(self, message_id: int) -> DecisionRow | None:
        return self._decision(
            "d.verdict = %(v)s AND %(m)s IN (d.message_id, n.message_id)",
            {"v": REJECT, "m": message_id},
        )

    def save_decision(self, d: DecisionRow) -> bool:
        """Decision and release in one transaction. False: there is a decision already."""
        import psycopg

        try:
            with self.conn.transaction():
                self.conn.execute(
                    "INSERT INTO docs.decisions (proposal_id, proposal_hash, verdict, "
                    "telegram_user_id, message_id, update_id, decided_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    (
                        d.proposal_id,
                        d.proposal_hash,
                        d.verdict,
                        d.telegram_user_id,
                        d.message_id,
                        d.update_id,
                        d.decided_at,
                    ),
                )
                if d.verdict == APPROVE:
                    self.conn.execute(
                        "INSERT INTO docs.releases (proposal_id, proposal_hash, released_at) "
                        "VALUES (%s, %s, %s)",
                        (d.proposal_id, d.proposal_hash, d.decided_at),
                    )
        except psycopg.errors.UniqueViolation:
            return False
        return True

    def add_event(self, e: EventRow) -> bool:
        """False if this update, or this one-time event of the proposal, is stored already."""
        from psycopg.types.json import Jsonb

        cur = self.conn.execute(
            "INSERT INTO docs.events (kind, proposal_id, detail, update_id, created_at) "
            "VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
            (e.kind, e.proposal_id, Jsonb(e.detail or {}), e.update_id, e.created_at),
        )
        return cur.rowcount == 1

    def open_work(self) -> list[OpenWork]:
        rows = self.conn.execute(
            f"""SELECT * FROM (
                    SELECT {DECISION_COLUMNS},
                           d.verdict = %(approve)s AND NOT EXISTS (
                               SELECT 1 FROM docs.events e
                                WHERE e.proposal_id = d.proposal_id AND e.kind = %(sent)s) AS send,
                           NOT EXISTS (
                               SELECT 1 FROM docs.events e
                                WHERE e.proposal_id = d.proposal_id AND e.kind = ANY(%(edited)s)) AS edit
                      FROM docs.decisions d) w
                 WHERE send OR edit ORDER BY decided_at""",
            {
                "approve": APPROVE,
                "sent": DRAFT_SENT,
                "edited": [MESSAGE_EDITED, EDIT_GIVEN_UP],
            },
        ).fetchall()
        out = []
        for *decision, send, edit in rows:
            d = DecisionRow(*decision)
            p = self.proposal(d.proposal_id)
            if p is not None:
                out.append(OpenWork(d, p, send, edit))
        return out
