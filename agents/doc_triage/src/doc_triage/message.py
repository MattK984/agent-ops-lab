"""The Telegram message of one proposal. Every value from outside is escaped, the HTML is never cut."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from datetime import datetime

from doc_triage import decide, model
from doc_triage.dates import BERLIN
from doc_triage.decide import Decision, Facts
from doc_triage.draft import NOT_CHECKED, finding_text, local_time
from doc_triage.text import clean, shorten

MAX_TEXT = 4096  # visible characters of a message
ROOM_FOR_RESULT = 200  # the approver adds the result line later
MAX_ACTION = 200

TYPES = {
    model.ADVISORY: "Advisory",
    model.ACCESS: "Access request",
    model.OTHER: "Other document",
    None: "Document",
}
STEPS = {
    decide.MANUAL: "handle by hand",
    decide.NO_ACTION: "no action",
    decide.TICKET: "ticket",
    decide.DECLINE: "decline",
    decide.ASK: "ask",
    decide.GRANT: "grant",
}
LABELS = {
    "sender": "Sender",
    "product": "Product",
    "affected_versions": "Affected versions",
    "fix": "Fix",
    "company": "Company",
    "person": "Person",
    "purpose": "Purpose",
    "start": "Start",
    "end": "End",
    "permanent": "Permanent access",
    "path": "Way in",
}
FIELDS = {
    model.ADVISORY: ("sender", "product", "affected_versions", "fix"),
    model.ACCESS: ("company", "person", "purpose", "start", "end", "permanent", "path"),
}
PATHS = {
    model.GATEWAY: "the plant's remote access server",
    model.OTHER_PATH: "another way in",
    model.NOT_STATED: "not stated",
}


@dataclass(frozen=True)
class Limits:
    quote: int | None = None  # characters
    rows: int | None = None  # assets and findings


# Quotes get shorter first; only a flood of assets or CVE ids also shortens the lists
STAGES = (
    Limits(),
    *(Limits(quote=n) for n in (200, 120, 60, 30)),
    *(Limits(quote=30, rows=n) for n in (12, 6, 3)),
)


def visible_length(text: str) -> int:
    """What Telegram counts: the text without tags, entities resolved, in UTF-16 units."""
    plain = html.unescape(re.sub(r"<[^>]*>", "", text))
    return len(plain.encode("utf-16-le")) // 2


def _e(text: str) -> str:
    return html.escape(clean(text), quote=True)


def _rows(rows: list[str], limit: int | None) -> list[str]:
    if limit is None or len(rows) <= limit:
        return rows
    return [*rows[:limit], f"… {len(rows) - limit} more in the draft or document"]


def _fact_lines(facts: Facts, limits: Limits) -> list[str]:
    lines = []
    for name in FIELDS.get(facts.doc_type or "", ()):
        f = facts.fields.get(name)
        value = f.value if f else "not stated"
        if f and name in ("start", "end"):
            value = local_time(value)
        elif f and name == "path":
            value = PATHS[value]
        lines.append(f"{LABELS[name]}: {_e(value)}")
        if f and f.quote:
            lines.append(f"   “{_e(shorten(clean(f.quote), limits.quote))}”")
    return lines


def _finding_lines(facts: Facts) -> list[str]:
    if not facts.cves:
        return ["No CVE id in the document"]
    if not facts.assets:
        return [f"CVE ids: {', '.join(facts.cves[:10])}"]
    if not facts.findings_checked:
        return [f"{', '.join(facts.cves[:10])}: {NOT_CHECKED}"]
    return [
        f"{f.cve} on {_e(f.asset)}: {_e(shorten(finding_text(f), MAX_ACTION))}"
        for f in facts.findings
    ]


def _html(shown_id: str, name: str, facts: Facts, d: Decision, limits: Limits) -> str:
    lines = [f"📄 <b>Proposal {shown_id} · {TYPES[facts.doc_type]}</b>"]
    if facts.summary:
        lines.append(_e(facts.summary))
    lines += ["", f"<b>Next step: {STEPS[d.next_step]}</b>", f"Rule: {_e(d.rule)}"]
    if d.next_step == decide.ASK:
        lines += [f"- {_e(p)}" for p in d.problems]
    if facts.doc_type in FIELDS:
        lines += ["", "<b>Facts</b>", *_fact_lines(facts, limits)]
        assets = [f"{_e(a.id)}: {_e(a.role)}" for a in facts.assets]
        lines += ["", "<b>Assets</b>", *(_rows(assets, limits.rows) or ["none"])]
        if facts.doc_type == model.ADVISORY or facts.cves:
            lines += ["", "<b>Findings</b>", *_rows(_finding_lines(facts), limits.rows)]
    lines += ["", f"File: {_e(name)}"]
    return "\n".join(lines)


def render(shown_id: str, name: str, facts: Facts, decision: Decision) -> str:
    """The HTML text, short enough to leave room for the result line."""
    text = ""
    for limits in STAGES:
        text = _html(shown_id, name, facts, decision, limits)
        if visible_length(text) <= MAX_TEXT - ROOM_FOR_RESULT:
            break
    return text


def plain(text: str) -> str:
    return html.unescape(re.sub(r"<[^>]*>", "", text))


def result_line(verdict: str, at: datetime) -> str:
    """What the approver adds to the message."""
    when = f"{at.astimezone(BERLIN):%Y-%m-%d %H:%M} (Europe/Berlin)"
    if verdict == "approve":
        return f"✅ <b>Approved</b> {when}"
    return f"❌ <b>Rejected</b> {when}\nReply to this message within 7 days to give a reason."
