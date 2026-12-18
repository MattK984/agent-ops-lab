"""Trust tiers for analyses and the recall rule (PROJ-9, Q-2.4-08).

The tier of an analysis is derived, never stored:

    source       not written by a model (model = 'rule-only'): the rule floor plus feed facts
    approved     a model row that a person approved (an `analysis_approved` decision event names it)
    unconfirmed  any other model row

Recall uses only the tiers in TRIAGE_RECALL_TIERS (default `source,approved`). Whatever the tiers,
a guard-rejected row is never recalled, and a flagged row (needs_review) only when it is approved.
Postgres applies the same rule inside the recall query (db/migrations/007_trust_tiers.sql,
view cve.analysis_tiers); the in-memory store and the eval runner use `recall_allowed` below.

The recall order (PROJ-10, Q-2.4-09) is TRIAGE_RECALL_ORDER: `similarity` (default) or
`approved_first`, which puts approved rows before the other allowed rows, each group in similarity
order. Under `approved_first` the stores look at the top 2 * k allowed rows, then `order_recall`.
See docs/cve-triage/trust.md.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

SOURCE, APPROVED, UNCONFIRMED = "source", "approved", "unconfirmed"
TIERS = (SOURCE, APPROVED, UNCONFIRMED)
DEFAULT_TIERS = (SOURCE, APPROVED)
RULE_ONLY_MODEL = "rule-only"
APPROVAL = "analysis_approved"  # the decision reason of an approval
RECALL_TIERS_ENV = "TRIAGE_RECALL_TIERS"
SIMILARITY, APPROVED_FIRST = "similarity", "approved_first"
RECALL_ORDERS = (SIMILARITY, APPROVED_FIRST)
DEFAULT_ORDER = SIMILARITY
RECALL_ORDER_ENV = "TRIAGE_RECALL_ORDER"


def tier_of(model: str | None, approved: bool) -> str:
    """The trust tier of one analysis from its `model` column and whether an approval names it."""
    if approved:
        return APPROVED
    return SOURCE if model == RULE_ONLY_MODEL else UNCONFIRMED


def parse_tiers(value: str | None) -> tuple[str, ...]:
    """TRIAGE_RECALL_TIERS as a tuple of tier names. Empty or unset means DEFAULT_TIERS.
    An unknown name raises ValueError (the job refuses to start)."""
    names = [n.strip().lower() for n in (value or "").split(",") if n.strip()]
    if not names:
        return DEFAULT_TIERS
    bad = [n for n in names if n not in TIERS]
    if bad:
        raise ValueError(
            f"{RECALL_TIERS_ENV} has unknown tier(s) {', '.join(bad)}; "
            f"use a comma list of {', '.join(TIERS)} (empty = {','.join(DEFAULT_TIERS)})"
        )
    return tuple(dict.fromkeys(names))


def recall_allowed(row: dict[str, Any], tiers: Iterable[str] = DEFAULT_TIERS) -> bool:
    """May this analysis (with `tier`, `guard_result`, optional `needs_review`) be recalled?"""
    tier = row.get("tier")
    if tier not in set(tiers):
        return False
    if row.get("guard_result") == "rejected":
        return False
    return not (row.get("needs_review") and tier != APPROVED)


def filter_recall(
    rows: list[dict[str, Any]], tiers: Iterable[str] = DEFAULT_TIERS
) -> list[dict[str, Any]]:
    """The rows `recall_allowed` keeps, in their order."""
    keep = tuple(tiers)
    return [r for r in rows if recall_allowed(r, keep)]


def parse_order(value: str | None) -> str:
    """TRIAGE_RECALL_ORDER as an order name. Empty or unset means DEFAULT_ORDER.
    An unknown name raises ValueError (the job refuses to start)."""
    name = (value or "").strip().lower()
    if not name:
        return DEFAULT_ORDER
    if name not in RECALL_ORDERS:
        raise ValueError(
            f"{RECALL_ORDER_ENV} has unknown order {name}; "
            f"use one of {', '.join(RECALL_ORDERS)} (empty = {DEFAULT_ORDER})"
        )
    return name


def order_recall(
    rows: list[dict[str, Any]], order: str, k: int
) -> list[dict[str, Any]]:
    """The first `k` rows in recall order. Rows come in similarity order and have already passed
    `filter_recall`; this does not filter. `approved_first` is a stable sort by tier (approved,
    then the rest), so each group keeps its similarity order."""
    if order == APPROVED_FIRST:
        rows = sorted(rows, key=lambda r: r.get("tier") != APPROVED)
    elif order != SIMILARITY:
        raise ValueError(f"unknown recall order {order!r}")
    return rows[:k]
