"""What the CVE agent already knows about a CVE on an asset: read-only, from the plant database.

The role docs_findings_reader (db/roles/docs_findings_reader.sql) reads the needed columns only. If the
database does not answer, the result is None and the proposal says "findings not checked"."""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from doc_triage.log import log

Pair = tuple[str, str]  # CVE id, asset id
CONNECT_SECONDS = 5

# Copy of URL_RE in cve_triage/priority.py: the CVE agent withholds an action with a URL
_URL_TLDS = (
    "com|net|org|io|info|biz|co|me|app|dev|xyz|top|site|online|ru|cn|de|eu|uk|us|gov|edu"
    "|invalid|example|test|local"
)
_URL_RE = re.compile(
    rf"https?://|\bwww\.|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:{_URL_TLDS})/", re.IGNORECASE
)


@dataclass(frozen=True)
class Finding:
    """One row of cve.current_findings."""

    priority: str
    status: str  # open | retired
    action: str | None
    guard_result: str

    @property
    def shown_action(self) -> str | None:
        """The stored next step, only if the CVE agent would show it."""
        if (
            self.guard_result == "rejected"
            or not self.action
            or _URL_RE.search(self.action)
        ):
            return None
        return self.action


Findings = Callable[[list[Pair]], dict[Pair, Finding] | None]

SQL = """
SELECT cve_id, host_id, final_priority, status, recommended_action, guard_result
  FROM cve.current_findings
 WHERE cve_id = ANY(%s) AND host_id = ANY(%s)
"""
# A role that could change the plant database must not be used here
WRITE_SQL = """
SELECT r.rolsuper OR EXISTS (
         SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = 'cve' AND c.relkind IN ('r', 'p')
            AND (pg_has_role(current_user, c.relowner, 'MEMBER')
                 OR has_any_column_privilege(c.oid, 'INSERT, UPDATE')
                 OR has_table_privilege(c.oid, 'DELETE, TRUNCATE')))
  FROM pg_roles r WHERE r.rolname = current_user
"""


def not_checked(pairs: list[Pair]) -> None:
    return None


class PostgresFindings:
    def __init__(self, **connection: Any):
        self.connection = connection

    @classmethod
    def from_env(cls) -> Findings:
        password = os.getenv("DOCS_FINDINGS_PASSWORD")
        if not password:
            log("DOCS_FINDINGS_PASSWORD is empty: findings are not checked")
            return not_checked
        return cls(
            user=os.getenv("DOCS_FINDINGS_USER") or "docs_findings_reader",
            password=password,
            dbname=os.getenv("DOCS_FINDINGS_DB") or "agent_ops",
        )

    def __call__(self, pairs: list[Pair]) -> dict[Pair, Finding] | None:
        import psycopg

        try:
            with psycopg.connect(
                **self.connection,
                connect_timeout=CONNECT_SECONDS,
                options="-c default_transaction_read_only=on -c statement_timeout=5000",
            ) as conn:
                return read_findings(conn, pairs)
        except psycopg.Error as exc:
            log(f"findings not checked: {type(exc).__name__}")
            return None


def read_findings(conn: Any, pairs: list[Pair]) -> dict[Pair, Finding]:
    if conn.execute(WRITE_SQL).fetchone()[0]:
        raise SystemExit(
            "refusing to start: DOCS_FINDINGS_USER can write to the plant database. "
            "Use the role from db/roles/docs_findings_reader.sql"
        )
    cves, assets = sorted({c for c, _ in pairs}), sorted({a for _, a in pairs})
    rows = conn.execute(SQL, (cves, assets)).fetchall()
    wanted = set(pairs)
    return {
        (cve, asset): Finding(priority, status, action, guard)
        for cve, asset, priority, status, action, guard in rows
        if (cve, asset) in wanted
    }
