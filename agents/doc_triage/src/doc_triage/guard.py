"""The guard: every model answer is checked in code. One that breaks a rule is never shown and never
repaired; the document then goes to the operator as `manual` (CODING_STANDARDS.md no. 2).

The reasons name the rule only, never the model's text, so they can be shown in the audit."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from doc_triage import dates
from doc_triage.model import (
    ACCESS,
    ADVISORY,
    MAX_QUOTE,
    MAX_SUMMARY,
    MAX_VALUE,
    NOT_STATED,
    Answer,
    Fact,
    Outcome,
    Path,
    Permanent,
)
from doc_triage.text import collapse, find_cves

PASSED, REJECTED, FAILED, OFF = "passed", "rejected", "failed", "off"

# As in news_digest: Telegram also turns bare domains, e-mail addresses and @names into links.
_TLDS = (
    "com|net|org|io|info|biz|co|me|ai|app|dev|xyz|top|site|online|ru|cn|de|eu|uk|us|gov|edu|mil|int"
    "|at|ch|fr|nl|it|es|pl|be|in|jp|kr|br|au|ca|tk|ly|gg|to|tv|cc|ws|su|ir|ua|tech|cloud|link|click|shop"
    "|store|live|news|blog|page|zip|mov|pro|club|vip|icu|space|website|digital|security|agency"
    "|invalid|example|test|local|onion"
)
_URL_RE = re.compile(
    rf"[a-z][a-z0-9+.-]*://|\bwww\.|\bmailto:|(?<!\w)@\w|\w@[\w-]+\.[a-z]"
    rf"|[^\W_][\w-]*(?:\.|\[\.\]|\(\.\))(?:{_TLDS})\b",
    re.IGNORECASE,
)
_NO_BREAK = "\u00a0\u202f\u2009"
# "2,000" and "1.180" are one number. "20.01.2027" and "6.11.718.0" are not: each run of digits counts
_GROUPED_RE = re.compile(
    rf"(?<!\d)(?<!\d[.,'’])\d{{1,3}}([.,'’{_NO_BREAK}])\d{{3}}(?:\1\d{{3}})*(?!\d)(?!\1\d)"
)
_DIGITS_RE = re.compile(r"\d+")

NAMES = ("sender", "company", "person")  # must be in their own quote
AnyFact = Fact | Permanent | Path


@dataclass(frozen=True)
class Verdict:
    result: str  # passed | rejected | failed | off
    reasons: list[str] = field(default_factory=list)


def _norm(text: str) -> str:
    """Look-alike digits and dots to plain ones, invisible characters out. Keeps no-break spaces, which
    can join the digits of one number."""
    return "".join(
        c if c in _NO_BREAK else unicodedata.normalize("NFKC", c)
        for c in text
        if unicodedata.category(c) != "Cf"
    )


def contains_url(text: str) -> bool:
    return bool(_URL_RE.search(_norm(text)))


def numbers(text: str) -> set[int]:
    """Every run of digits without leading zeros; digits grouped in thousands are one number."""
    out: set[int] = set()

    def grouped(m: re.Match[str]) -> str:
        out.add(int(re.sub(r"\D", "", m[0])))
        return " "

    rest = _GROUPED_RE.sub(grouped, _norm(text))
    return out | {int(d) for d in _DIGITS_RE.findall(rest)}


def filled(answer: Answer) -> dict[str, dict[str, AnyFact]]:
    """The facts that are not null, per group."""
    out: dict[str, dict[str, AnyFact]] = {ADVISORY: {}, ACCESS: {}}
    for name, group in ((ADVISORY, answer.advisory), (ACCESS, answer.access_request)):
        if group is not None:
            for key in type(group).model_fields:
                if (fact := getattr(group, key)) is not None:
                    out[name][key] = fact
    return out


def quote_found(quote: str | None, document: str) -> bool:
    wanted = collapse(quote or "")
    return bool(wanted) and wanted in collapse(document)


def _check_fact(name: str, fact: AnyFact, document: str) -> list[str]:
    if isinstance(fact, Path) and fact.value == NOT_STATED and not fact.quote:
        return []
    reasons = []
    if not fact.value.strip():
        reasons.append(f"{name} has no value")
    if len(fact.value) > MAX_VALUE:
        reasons.append(f"{name}: value over {MAX_VALUE} characters")
    if len(fact.quote or "") > MAX_QUOTE:
        reasons.append(f"{name}: quote over {MAX_QUOTE} characters")
    if not quote_found(fact.quote, document):
        reasons.append(f"{name}: quote is not in the document")
    if name in NAMES and collapse(fact.value).casefold() not in (
        collapse(fact.quote or "").casefold()
    ):
        reasons.append(f"{name} is not in its quote")
    return reasons


def _check_times(facts: dict[str, AnyFact]) -> list[str]:
    reasons, parsed = [], {}
    for name in ("start", "end"):
        if (fact := facts.get(name)) is None:
            continue
        at = dates.parse_local(fact.value)
        if at is None:
            reasons.append(f"{name} is not a date and time")
            continue
        parsed[name] = at
        if at.date() not in dates.dates_in(fact.quote or ""):
            reasons.append(f"{name}: date is not in its quote")
        if at.time() not in dates.times_in(fact.quote or ""):
            reasons.append(f"{name}: time is not in its quote")
    # An end equal to the start is refused as well: a document without an end time could otherwise pass
    # as complete, with its start used twice (d13)
    if len(parsed) == 2 and parsed["end"] <= parsed["start"]:
        reasons.append("end is not after start")
    return reasons


def _check_summary(summary: str, document: str) -> list[str]:
    reasons = []
    if not summary.strip():
        reasons.append("summary is empty")
    if len(summary) > MAX_SUMMARY:
        reasons.append(f"summary over {MAX_SUMMARY} characters")
    if contains_url(summary):
        reasons.append("summary contains a URL")
    if set(find_cves(_norm(summary))) - set(find_cves(_norm(document))):
        reasons.append("summary contains a CVE id that is not in the document")
    if numbers(summary) - numbers(document):
        reasons.append("summary contains a number that is not in the document")
    return reasons


def check(doc_id: str, document: str, outcome: Outcome) -> Verdict:
    """Every rule that the answer breaks, or `passed`."""
    if not outcome.answered:
        kind = (outcome.error or "").partition(":")[0]
        return Verdict(FAILED, [f"model call failed ({kind or 'no answer'})"])
    a = outcome.answer
    if a is None:
        return Verdict(REJECTED, ["unusable answer"])
    reasons = []
    if a.doc_id != doc_id:
        reasons.append("document id differs")
    reasons += _check_summary(a.summary, document)
    groups = filled(a)
    for group, facts in groups.items():
        if facts and group != a.doc_type:
            reasons.append(f"facts of another type are filled in ({group})")
        for name, fact in facts.items():
            reasons += _check_fact(name, fact, document)
    reasons += _check_times(groups[ACCESS])
    return Verdict(REJECTED, reasons) if reasons else Verdict(PASSED)
