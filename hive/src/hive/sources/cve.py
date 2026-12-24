"""CVE agent: assessments, finding states, decisions of people, and the CVE data itself."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any

from hive import times
from hive.facts import (
    ANALYSIS_APPROVED,
    ASSESSED_ON,
    ASSET,
    CODE,
    CVE,
    FINDING_STATE,
    HAS_PROPERTIES,
    MODEL,
    PERSON,
    PRIORITY_REASON,
    RISK_DECISION,
    Entity,
    Fact,
)
from hive.text import contains_url

RULE_ONLY = "rule-only"  # cve.analyses.model of an analysis without a model
REJECTED = "rejected"
APPROVAL = "analysis_approved"
DECISIONS = {"risk_accepted": "accepted", "acceptance_revoked": "revoked"}

# The kinds of guard reason that quote what a model or a parser wrote (cve_triage/priority.py): how they
# start, and what is stored instead. The quoted text never reaches the memory
QUOTING = {
    "no usable model output": "no usable model output",
    "identity mismatch": "identity mismatch",
    "invalid priority": "invalid priority",
    "mentions CVE ids that are not in the evidence": "mentions CVE ids that are not in the evidence",
    "cited_fields not in the input": "cited_fields not in the input",
    "cited control ": "cited control is not listed for this asset",
}

# Five keys of `evidence`, never all of it: it also holds rejected model output. Of `model_error` only
# whether there is one. The two reasons keep their JSON type, so that a malformed one can be told from a text
ANALYSES_SQL = """
SELECT id, run_id, cve_id, host_id, final_priority, rule_priority, guard_result, needs_review,
       recommended_action, model, created_at, evidence->>'route' AS route,
       coalesce((evidence->'fingerprint'->>'deferred')::boolean, false)
         OR evidence->>'model_error' IS NOT NULL AS deferred,
       evidence->'rule_reason' AS rule_reason, evidence->'guard_reasons' AS guard_reasons
  FROM cve.analyses ORDER BY id
"""
EVENTS_SQL = """
SELECT id, run_id, cve_id, host_id, event, reason, actor, valid_until, created_at,
       rationale->>'risk' AS risk, rationale->'options' AS options, rationale->>'note' AS note,
       (rationale->>'synthetic')::boolean IS TRUE AS synthetic,
       (rationale->>'analysis_id')::bigint AS analysis_id
  FROM cve.finding_events ORDER BY id
"""
CVES_SQL = """
SELECT cve_id, cvss_score::float AS cvss, severity, kev_added, updated_at
  FROM cve.cves WHERE cve_id = ANY(%s) ORDER BY cve_id
"""
CURRENT_SQL = "SELECT cve_id, host_id, final_priority, status FROM cve.current_findings"


@dataclass(frozen=True)
class AnalysisRow:
    id: int
    run_id: int
    cve_id: str
    host_id: str
    final_priority: str
    rule_priority: str
    guard_result: str
    needs_review: bool
    recommended_action: str | None
    model: str | None
    created_at: datetime
    route: str | None
    deferred: bool
    rule_reason: Any  # these two as stored: any JSON value
    guard_reasons: Any


@dataclass(frozen=True)
class EventRow:
    id: int
    run_id: int | None
    cve_id: str
    host_id: str
    event: str  # retired | reopened | decision
    reason: str
    actor: str | None
    valid_until: date | None
    created_at: datetime
    risk: str | None
    options: list[str] | None
    note: str | None
    synthetic: bool
    analysis_id: int | None


@dataclass(frozen=True)
class CveRow:
    cve_id: str
    cvss: float | None
    severity: str | None
    kev_added: date | None
    updated_at: datetime


def _shown_action(row: AnalysisRow) -> str | None:
    """The stored next step, only if the CVE agent would show it."""
    if row.guard_result == REJECTED or contains_url(row.recommended_action):
        return None
    return row.recommended_action


def assessment(row: AnalysisRow) -> Fact:
    return Fact(
        Entity(CVE, row.cve_id),
        ASSESSED_ON,
        Entity(ASSET, row.host_id),
        CODE if row.model == RULE_ONLY else MODEL,
        row.created_at,
        CVE,
        f"cve.analyses#{row.id}",
        {
            "final_priority": row.final_priority,
            "rule_priority": row.rule_priority,
            "route": row.route or "llm",
            "guard_result": row.guard_result,
            "needs_review": row.needs_review,
            "deferred": row.deferred,
            "run_id": row.run_id,
            "recommended_action": _shown_action(row),
        },
    )


def _guard_reason(text: str) -> str:
    return next(
        (kind for start, kind in QUOTING.items() if text.startswith(start)), text
    )


def priority_reason(row: AnalysisRow) -> Fact | None:
    """Why the rule gave its priority and what the guard did, both written by code. None if no usable
    reason is stored."""
    if not isinstance(row.rule_reason, str) or not row.rule_reason.strip():
        return None
    reasons = row.guard_reasons if isinstance(row.guard_reasons, list) else []
    return Fact(
        Entity(CVE, row.cve_id),
        PRIORITY_REASON,
        Entity(ASSET, row.host_id),
        CODE,
        row.created_at,
        CVE,
        f"cve.analyses#{row.id}",
        {
            "rule_reason": row.rule_reason,
            "guard_reasons": [_guard_reason(r) for r in reasons if isinstance(r, str)],
        },
    )


def event(row: EventRow) -> Fact:
    predicate, origin = FINDING_STATE, CODE
    value: dict[str, Any]
    valid_until = None
    if row.event != "decision":
        value = {"state": row.event, "reason": row.reason, "run_id": row.run_id}
    elif row.reason == APPROVAL:
        predicate, origin = ANALYSIS_APPROVED, PERSON
        value = {"analysis_id": row.analysis_id}
    else:
        predicate, origin = RISK_DECISION, PERSON
        value = {
            "decision": DECISIONS[row.reason],
            "actor": row.actor,
            "risk": row.risk,
            "options": row.options or [],
            "note": row.note,
            "synthetic": row.synthetic,
            "valid_until": row.valid_until.isoformat() if row.valid_until else None,
        }
        if row.valid_until:  # it holds through that day
            valid_until = times.day_end(row.valid_until)
    return Fact(
        Entity(CVE, row.cve_id),
        predicate,
        Entity(ASSET, row.host_id),
        origin,
        row.created_at,
        CVE,
        f"cve.finding_events#{row.id}",
        value,
        valid_until=valid_until,
    )


def properties(row: CveRow) -> Fact:
    kev = row.kev_added
    return Fact(
        Entity(CVE, row.cve_id),
        HAS_PROPERTIES,
        None,
        CODE,
        row.updated_at,
        CVE,
        f"cve.cves#{row.cve_id}",
        {
            "cvss": row.cvss,
            "severity": row.severity,
            "kev_added": kev.isoformat() if kev else None,
        },
        valid_from=times.day_start(kev) if kev else None,
    )


class PostgresPlant:
    """The plant database, inside one REPEATABLE READ transaction of the caller."""

    def __init__(self, conn: Any):
        self.conn = conn

    def _rows(self, row_type: Any, sql: str, *args: Any) -> list[Any]:
        from psycopg.rows import class_row

        with self.conn.cursor(row_factory=class_row(row_type)) as cur:
            return cur.execute(sql, args or None).fetchall()

    def analyses(self) -> list[AnalysisRow]:
        return self._rows(AnalysisRow, ANALYSES_SQL)

    def events(self) -> list[EventRow]:
        return self._rows(EventRow, EVENTS_SQL)

    def cves(self, ids: Iterable[str]) -> list[CveRow]:
        return self._rows(CveRow, CVES_SQL, sorted(ids))

    def current_findings(self) -> dict[tuple[str, str], tuple[str, str]]:
        return {
            (cve, host): (priority, status)
            for cve, host, priority, status in self.conn.execute(CURRENT_SQL).fetchall()
        }
