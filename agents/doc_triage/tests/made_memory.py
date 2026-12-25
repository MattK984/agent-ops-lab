"""Made-up answers of the shared memory, in the shape of `python -m hive.ask briefing --json`. That the real
memory gives this shape is tested in hive/tests/test_whole_way.py."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime
from typing import Any

from support import NOW

from doc_triage.memory import NotAsked, Question

SYNCED = NOW.replace(hour=7, minute=5)
CVE = "CVE-2026-1001"


def row(source: str, tier: str = "source", **more: Any) -> dict[str, Any]:
    return {"source": source, "tier": tier, **more}


def finding(asset: str, cve: str = CVE, tier: str = "unconfirmed") -> dict[str, Any]:
    return row(
        "cve.analyses#7", tier, subject={"key": cve}, object={"key": asset, "kind": "x"}
    )


def count(asset: str, n: int = 0) -> dict[str, Any]:
    first = finding(asset, "CVE-2026-9001") | {"source": "cve.analyses#90"}
    return {"count": n, "unconfirmed": n, "first": first if n else None}


def exploited(
    asset: str = "plc-press-01",
    *,
    tier: str = "unconfirmed",
    kev: str = "source",
    reason: str | None = "source",
    reason_row: str = "cve.analyses#7",
    state: str = "open",
    action: str = "Block port 502.",
) -> dict[str, Any]:
    return finding(asset, tier=tier) | {
        "state": state,
        "value": {"final_priority": "P1"},
        "untrusted_text": {"recommended_action": action},
        "properties": row(f"cve.cves#{CVE}", kev, value={"kev_added": "2026-12-01"}),
        "reason": row(reason_row, reason) if reason else None,
    }


def session(
    start: str | None,
    end: str | None,
    tier: str = "approved",
    company: str = "Nordhang Press Systems",
) -> dict[str, Any]:
    return row(
        "docs.releases#1",
        tier,
        valid_from=start,
        valid_until=end,
        untrusted_text={"supplier_name": company},
    )


def document(
    decision: str | None,
    at: str = "2027-01-10T09:00:00+01:00",
    step: str = "decline",
    tier: str = "approved",
    file: str = "old-request.txt",
) -> dict[str, Any]:
    decided = None
    if decision:
        decided = row(
            "docs.decisions#3", tier, known_at=at, value={"decision": decision}
        )
    return {
        "properties": row(
            "docs.proposals#5",
            "unconfirmed",
            known_at="2027-01-09T08:00:00+01:00",
            value={"doc_type": "access_request", "next_step": step},
            untrusted_text={"file_name": file},
        ),
        "decision": decided,
    }


def answer(
    asked: Question,
    *,
    unmatched: bool = False,
    synced: datetime | None = SYNCED,
    server_p1: int = 10,
    missing: tuple[str, ...] = (),
    p1: int = 0,
    kev: list[dict[str, Any]] | None = None,
    sessions: list[dict[str, Any]] | None = None,
    requests: list[dict[str, Any]] | None = None,
    documents: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """All facts are about the first asset."""
    assets = [a for a in asked.assets if a not in missing]
    parts = []
    for n, a in enumerate(assets):
        listed = kev or [] if n == 0 else []
        matched = asked.supplier is not None and not unmatched
        parts.append(
            {
                "asset": a,
                "remote_access_server": False,
                "open_p1": count(a, p1 if n == 0 else 0),
                "known_exploited": {
                    "count": len(listed),
                    "unconfirmed": 0,
                    "kev_not_known_or_hidden": 0,
                    "list": listed,
                },
                "access_overlapping": (sessions or [] if n == 0 else [])
                if asked.start
                else None,
                "earlier_requests": (requests or [] if n == 0 else [])
                if matched
                else None,
                "documents_on_cves": (documents or [] if n == 0 else [])
                if asked.cves
                else None,
            }
        )
    supplier = None
    if asked.supplier:
        supplier = {"id": None if unmatched else "x", "unmatched": unmatched}
    server = {
        "asset": "ra-gw-01",
        "found": True,
        "open_p1": count("ra-gw-01", server_p1),
        "known_exploited": count("ra-gw-01") | {"kev_not_known_or_hidden": 0},
    }
    at = synced.isoformat() if synced else None
    return deepcopy(
        {
            "question": {
                "kind": "briefing",
                "id": None,
                "as_of": None,
                "tiers": ["source", "approved", "unconfirmed"],
                "assets": list(asked.assets),
                "supplier": asked.supplier,
                "cves": list(asked.cves),
                "from": asked.start.isoformat() if asked.start else None,
                "to": asked.end.isoformat() if asked.end else None,
            },
            "synced": {
                s: {"last_success": at, "old": False}
                for s in ("inventory", "docs", "cve", "news")
            },
            "hidden": {"facts": 0, "depending": 0},
            "not_found": list(missing),
            "found": bool(assets),
            "answer": {
                "supplier": supplier,
                "assets": parts,
                "remote_access_server": server,
            }
            if assets
            else None,
        }
    )


class Made:
    """A memory that always answers with these facts, and keeps the questions."""

    def __init__(self, change: Any = None, **facts: Any):
        self.facts, self.change = facts, change
        self.asked: list[Question] = []

    def __call__(self, asked: Question) -> dict[str, Any] | NotAsked:
        self.asked.append(asked)
        found = answer(asked, **self.facts)
        if self.change:
            changed = self.change(found)
            return found if changed is None else changed
        return found
