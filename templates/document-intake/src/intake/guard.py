"""The guard: every answer is checked in code before anything else sees it. One that breaks a rule is rejected
as a whole, never shown and never repaired; the document then goes to the person as `by_hand`.

It knows kinds of fields, not document types, so a new pack gets every check without new code. The reasons
name the check only, never the text of the answer, so they can be shown."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from datetime import time

from intake import dates
from intake.answer import Answer, FieldAnswer, Outcome
from intake.pack import CHOICE, DATETIME, NAME, Field, Pack
from intake.text import collapse, find_cves, passage_in

PASSED, REJECTED, NO_ANSWER = "passed", "rejected", "no_answer"
MAX_VALUE, MAX_QUOTE, MAX_SUMMARY = 200, 400, 220

# Bare domains, e-mail addresses and @names count too: many programs turn them into links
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


@dataclass(frozen=True)
class Verdict:
    result: str  # passed | rejected | no_answer
    reasons: tuple[str, ...] = ()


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


def quote_found(quote: str | None, document: str) -> bool:
    return passage_in(quote or "", document) is not None


def _check_field(f: Field, given: FieldAnswer, document: str) -> list[str]:
    out = []
    if not given.value.strip():
        out.append(f"{f.name} has no value")
    if len(given.value) > MAX_VALUE:
        out.append(f"{f.name}: value over {MAX_VALUE} characters")
    if len(given.quote or "") > MAX_QUOTE:
        out.append(f"{f.name}: quote over {MAX_QUOTE} characters")
    needs_quote = f.unquoted_choice is None or given.value != f.unquoted_choice
    if (needs_quote or given.quote) and not quote_found(given.quote, document):
        out.append(f"{f.name}: quote is not in the document")
    if f.kind == NAME and collapse(given.value).casefold() not in (
        collapse(given.quote or "").casefold()
    ):
        out.append(f"{f.name} is not in its quote")
    if f.kind == CHOICE and given.value not in f.choices:
        out.append(f"{f.name} is not one of the allowed values")
    if given.date_quote is not None:
        out += _check_date_quote(f, given.date_quote, document)
    if f.kind == DATETIME:
        out += _check_time(f.name, given, document)
    return out


def _check_date_quote(f: Field, date_quote: str, document: str) -> list[str]:
    if f.kind != DATETIME:
        return [f"{f.name} has a date quote but is not a time"]
    out = []
    if len(date_quote) > MAX_QUOTE:
        out.append(f"{f.name}: date quote over {MAX_QUOTE} characters")
    if not quote_found(date_quote, document):
        out.append(f"{f.name}: date quote is not in the document")
    return out


def _check_time(name: str, given: FieldAnswer, document: str) -> list[str]:
    """Without a passage of its own, the date is in the quote like the time. With one, a date in the quote must not
    contradict it. That the two passages belong together is for the reviewer to see."""
    at = dates.parse_local(given.value)
    if at is None:
        return [f"{name} is not a date and time"]
    out = []
    in_quote = dates.dates_in(given.quote or "")
    if given.date_quote is None:
        if at.date() not in in_quote:
            out.append(f"{name}: date is not in its quote")
    else:
        if at.date() not in dates.dates_in(given.date_quote):
            out.append(f"{name}: date is not in its date quote")
        if in_quote and at.date() not in in_quote:
            out.append(f"{name}: the quote has another date")
    if not _time_found(at.time(), given.quote or "", document):
        out.append(f"{name}: time is not in its quote")
    return out


def _time_found(wanted: time, quote: str, document: str) -> bool:
    """A clear time in the quote. Or an unclear one, such as "um vier", if the document states clearly which of its two
    readings is meant: the wanted one somewhere, and the other one nowhere."""
    if wanted in dates.times_in(quote):
        return True
    readings = [f.values for f in dates.find_unclear_times(quote) if wanted in f.values]
    if not readings:
        return False
    clear = dates.times_in(document)
    return wanted in clear and any(not (r - {wanted}) & clear for r in readings)


def _check_period(f: Field, filled: dict[str, FieldAnswer]) -> list[str]:
    """Equal times are refused as well: a document without a second time could otherwise pass as complete,
    with its first one used twice."""
    if f.after is None or f.name not in filled or f.after not in filled:
        return []
    first = dates.parse_local(filled[f.after].value)
    second = dates.parse_local(filled[f.name].value)
    if first is None or second is None or second > first:
        return []
    return [f"{f.name} is not after {f.after}"]


def _check_summary(summary: str, document: str) -> list[str]:
    out = []
    if not summary.strip():
        out.append("summary is empty")
    if len(summary) > MAX_SUMMARY:
        out.append(f"summary over {MAX_SUMMARY} characters")
    if contains_url(summary):
        out.append("summary contains a link")
    if find_cves(_norm(summary)) - find_cves(_norm(document)):
        out.append("summary contains a CVE id that is not in the document")
    # A date or a time of the document may be written in another form: 2027-03-20 for "20 March 2027"
    rest = dates.without_known(_norm(summary), _norm(document))
    if numbers(rest) - numbers(document):
        out.append("summary contains a number that is not in the document")
    return out


def _harmless(pack: Pack, filled: dict[str, FieldAnswer]) -> set[str]:
    """The model answers a field with `always` for every document. On a type without this field, the value that says
    nothing is ignored; any other value is not."""
    every = [f for t in pack.document_types for f in t.fields if f.always]
    return {
        f.name
        for f in every
        if f.name in filled and filled[f.name].value == f.unquoted_choice
    }


def _check_answer(pack: Pack, answer: Answer, document: str) -> list[str]:
    out = _check_summary(answer.summary, document)
    if answer.doc_type not in {t.name for t in pack.document_types}:
        return [*out, "unknown document type"]
    fields = {f.name: f for f in pack.fields_of(answer.doc_type)}
    filled = answer.filled()
    if set(filled) - set(fields) - _harmless(pack, filled):
        out.append("a field is filled in that this document type does not have")
    for name, f in fields.items():
        if name in filled:
            out += _check_field(f, filled[name], document)
    for f in fields.values():
        out += _check_period(f, filled)
    return out


def check(pack: Pack, document: str, outcome: Outcome) -> Verdict:
    """Every check that the answer fails, or `passed`."""
    if outcome.problem is not None:
        return Verdict(NO_ANSWER, (outcome.problem,))
    answer = outcome.answer
    if answer is None:
        return Verdict(REJECTED, ("the answer does not have the agreed form",))
    reasons = _check_answer(pack, answer, document)
    return Verdict(REJECTED, tuple(reasons)) if reasons else Verdict(PASSED)
