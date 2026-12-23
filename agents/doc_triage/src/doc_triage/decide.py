"""Facts and the next step, in code. A document can't choose its next step: the model only supplies
checked facts, and the first rule that matches wins."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Any

from doc_triage import dates, guard
from doc_triage.findings import Finding, Findings, Pair
from doc_triage.inventory import Inventory, Match, match_assets
from doc_triage.model import (
    ACCESS,
    ADVISORY,
    GATEWAY,
    OTHER,
    OTHER_PATH,
    Outcome,
)
from doc_triage.text import find_cves

MANUAL, NO_ACTION, TICKET = "manual", "no_action", "ticket"
DECLINE, ASK, GRANT = "decline", "ask", "grant"
MAX_SESSION = timedelta(hours=8)

REJECTED_RULE = "model output rejected"
OFF_RULE = "the model is switched off"
OTHER_RULE = "neither an advisory nor an access request"
NO_ASSET_RULE = "no asset of the plant is named"
TICKET_RULE = "an asset of the plant is named"
PERMANENT_RULE = "permanent access is never granted, only single sessions"
PATH_RULE = "access is only possible through the plant's own remote access server"
GRANT_RULE = (
    "a named person, an asset and a session of at most 8 hours through the plant's own remote "
    "access server"
)
ASK_RULE = "the request is not complete or breaks a limit"


@dataclass(frozen=True)
class Quoted:
    value: str
    quote: str | None


@dataclass(frozen=True)
class AssetFact:
    id: str
    role: str
    zone: str
    owner: str
    patch_window: str
    vendor_approval: bool
    installed: list[str]


@dataclass(frozen=True)
class FindingFact:
    cve: str
    asset: str
    state: str  # open | retired | not_assessed
    priority: str | None = None
    action: str | None = None


@dataclass(frozen=True)
class Facts:
    """Everything the proposal shows apart from the next step. Stored, and part of its hash."""

    doc_type: str | None  # None: the answer was rejected
    summary: str | None = None
    fields: dict[str, Quoted] = field(default_factory=dict)
    assets: list[AssetFact] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    findings: list[FindingFact] = field(default_factory=list)
    findings_checked: bool = True

    def as_json(self) -> dict[str, Any]:
        return asdict(self)

    def value(self, name: str) -> str | None:
        f = self.fields.get(name)
        return f.value if f else None


@dataclass(frozen=True)
class Decision:
    next_step: str
    rule: str
    problems: list[str] = field(default_factory=list)  # ask and decline: every reason


def _asset(m: Match) -> AssetFact:
    a = m.asset
    return AssetFact(
        a.id,
        a.role,
        a.zone,
        a.owner,
        a.patch_window,
        a.vendor_approval,
        list(m.installed),
    )


def _finding(pair: Pair, row: Finding | None) -> FindingFact:
    if row is None:
        return FindingFact(*pair, "not_assessed")
    if row.status != "open":
        return FindingFact(*pair, "retired")
    return FindingFact(*pair, "open", row.priority, row.shown_action)


def collect_facts(
    document: str,
    outcome: Outcome,
    verdict: guard.Verdict,
    inventory: Inventory,
    findings: Findings,
) -> Facts:
    """What the guard let through, plus what code finds in the text and in the plant database."""
    if verdict.result == guard.OFF:
        return Facts(OTHER)
    answer = outcome.answer
    if verdict.result != guard.PASSED or answer is None:
        return Facts(None)
    if answer.doc_type == OTHER:
        return Facts(OTHER, answer.summary)
    fields = {
        name: Quoted(f.value, f.quote)
        for name, f in guard.filled(answer)[answer.doc_type].items()
    }
    assets = [_asset(m) for m in match_assets(inventory, document)]
    cves = list(find_cves(document))
    pairs = [(c, a.id) for a in assets for c in cves]
    rows = findings(pairs) if pairs else {}
    return Facts(
        doc_type=answer.doc_type,
        summary=answer.summary,
        fields=fields,
        assets=assets,
        cves=cves,
        findings=[_finding(p, rows.get(p)) for p in pairs] if rows is not None else [],
        findings_checked=rows is not None,
    )


def is_name(person: str | None) -> bool:
    """At least two words, the first and the last with a capital letter. "One of our technicians" is not
    a named person."""
    words = (person or "").split()
    return len(words) >= 2 and words[0][0].isupper() and words[-1][0].isupper()


def _open_points(facts: Facts, intake: datetime) -> list[str]:
    """What is missing, too long or in the past, in the words of the reply."""
    out = []
    for name, text in (
        ("company", "the company that asks for access"),
        ("person", "the name of the person who will connect"),
        ("purpose", "the purpose of the access"),
        ("start", "the start of the session, with date and time"),
        ("end", "the end of the session, with date and time"),
    ):
        value = facts.value(name)
        if value is None or (name == "person" and not is_name(value)):
            out.append(f"missing: {text}")
    if not facts.assets:
        out.append("missing: the asset to connect to, by its name in our plant")
    if facts.value("path") != GATEWAY:
        out.append("not stated: that you connect through our remote access server")
    start = dates.parse_local(facts.value("start") or "")
    end = dates.parse_local(facts.value("end") or "")
    if start and end and dates.elapsed(start, end) > MAX_SESSION:
        out.append(
            "too long: a session can last at most 8 hours; please ask for single sessions"
        )
    if start and dates.in_berlin(start) < intake:
        out.append("in the past: the start of the session")
    return out


def decide(facts: Facts, verdict: guard.Verdict, intake: datetime) -> Decision:
    """`intake` is when the run read the document."""
    if verdict.result == guard.OFF:
        return Decision(MANUAL, OFF_RULE)
    if verdict.result != guard.PASSED:
        return Decision(MANUAL, REJECTED_RULE)
    if facts.doc_type == ADVISORY:
        if facts.assets:
            return Decision(TICKET, TICKET_RULE)
        return Decision(NO_ACTION, NO_ASSET_RULE)
    if facts.doc_type != ACCESS:
        return Decision(MANUAL, OTHER_RULE)
    refused = [
        rule
        for hit, rule in (
            (facts.value("permanent") == "yes", PERMANENT_RULE),
            (facts.value("path") == OTHER_PATH, PATH_RULE),
        )
        if hit
    ]
    if refused:
        return Decision(DECLINE, "; ".join(refused), refused)
    if points := _open_points(facts, intake):
        return Decision(ASK, ASK_RULE, points)
    return Decision(GRANT, GRANT_RULE)
