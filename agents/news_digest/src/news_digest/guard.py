"""The guard: every model answer is checked in code, and one that breaks a rule is never shown.

A rejected answer is not repaired. The item is listed under "Not rated" with its original title
(CODING_STANDARDS.md no. 2)."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from news_digest.feeds import find_cves
from news_digest.rating import MAX_HEADLINE, MAX_WHY, Outcome, RatingInput

PASSED, REJECTED, FAILED = "passed", "rejected", "failed"

# Wider than the CVE agent's check: Telegram also turns bare domains, e-mail addresses and @names
# into links. A heuristic; a false hit only costs the item its rating.
_TLDS = (
    "com|net|org|io|info|biz|co|me|ai|app|dev|xyz|top|site|online|ru|cn|de|eu|uk|us|gov|edu|mil|int"
    "|at|ch|fr|nl|it|es|pl|be|in|jp|kr|br|au|ca|tk|ly|gg|to|tv|cc|ws|su|ir|ua|tech|cloud|link|click|shop"
    "|store|live|news|blog|page|zip|mov|pro|club|vip|icu|space|website|digital|security|agency"
    "|invalid|example|test|local|onion"
)
_URL_RE = re.compile(
    rf"[a-z][a-z0-9+.-]*://|\bwww\.|\bmailto:|(?<!\w)@\w|\w@[\w-]+\.[a-z]|[^\W_][\w-]*(?:\.|\[\.\]|\(\.\))(?:{_TLDS})\b",
    re.IGNORECASE,
)
# Digits with thousands or decimal separators in between, also the (narrow) no-break space
_NUMBER_RE = re.compile(r"\d+(?:[.,'’]\d+|[\u00a0\u202f\u2009]\d{3}(?!\d))*")


@dataclass(frozen=True)
class Verdict:
    result: str  # passed | rejected | failed
    reasons: list[str] = field(default_factory=list)


def _norm(text: str) -> str:
    """Look-alike digits and dots to plain ones, invisible characters out. Keeps no-break spaces,
    which NFKC would turn into plain spaces, because they can join the digits of one number."""
    out = []
    for c in text:
        if unicodedata.category(c) == "Cf":
            continue
        out.append(c if c in "\u00a0\u202f\u2009" else unicodedata.normalize("NFKC", c))
    return "".join(out)


def contains_url(text: str) -> bool:
    return bool(_URL_RE.search(_norm(text)))


def numbers(text: str) -> set[str]:
    """Every number as its digits only: "2,000", "2.000" and "2000" are the same."""
    return {
        "".join(str(int(d)) for d in m if d.isdecimal())
        for m in _NUMBER_RE.findall(_norm(text))
    }


def check(item: RatingInput, outcome: Outcome) -> Verdict:
    """Every rule that the answer breaks, or `passed`."""
    r = outcome.rating
    if not outcome.answered:
        return Verdict(FAILED, [outcome.error or "no answer"])
    if r is None:
        return Verdict(REJECTED, [outcome.error or "unusable answer"])
    source_text = _norm(f"{item.title} {item.excerpt}")
    answer = f"{r.headline} {r.why}"
    reasons = []
    if r.item_id != item.item_id:
        reasons.append(f"item id differs: {r.item_id!r}")
    if len(r.headline) > MAX_HEADLINE:
        reasons.append(f"headline over {MAX_HEADLINE} characters")
    if len(r.why) > MAX_WHY:
        reasons.append(f"why over {MAX_WHY} characters")
    if not 1 <= r.importance <= 3:
        reasons.append(f"importance {r.importance} is not 1 to 3")
    if contains_url(r.headline) or contains_url(r.why):
        reasons.append("contains a URL")
    invented = sorted(set(find_cves(_norm(answer))) - set(find_cves(source_text)))
    if invented:
        reasons.append(f"CVE ids not in the input: {', '.join(invented)}")
    unknown = sorted(numbers(answer) - numbers(f"{source_text} {item.published}"))
    if unknown:
        reasons.append(f"numbers not in the input: {', '.join(unknown)}")
    if r.include and r.topic == "none":
        reasons.append("included with topic none")
    if r.include and not (r.headline.strip() and r.why.strip()):
        reasons.append("empty headline or why")
    return Verdict(REJECTED, reasons) if reasons else Verdict(PASSED)
