"""Rule priority floor and the deterministic guard around the LLM assessment.

Priority rules (product brief, "Priority rules"):

    P1  CVSS >= 9.0 on an exposed host, or CVE in CISA KEV on any affected host
    P2  CVSS >= 7.0 on an exposed host, or CVSS >= 9.0 anywhere else
    P3  CVSS >= 4.0, or no CVSS yet (unknown is not low)
    P4  everything else

"Exposed" = zone `internet` or `dmz`, or criticality `critical`.

The guard never trusts the model: it checks identity (no invented CVE or host),
the schema, a non-empty rationale, and the direction of any change against
the floor. Raising is free; lowering is allowed by one level at most, and only
when the model names a compensating control that the inventory lists for that
host, verbatim.

Exception (PROJ-12): a CVE in CISA KEV is never lowered. Whatever control is cited and however large
the lowering, the priority goes back to the rule priority, which is always P1 for KEV.

Three more checks (PROJ-9) run after the reject checks and never change the result above: they only
flag the row for review (needs_review) and add a reason. A raise of 2+ levels above the floor, a URL in
recommended_action (operator output then withholds the action), and cited_fields that name fields
that were not in the input. See docs/cve-triage/trust.md.

For a plant (`ot=True`, PROJ-11) one more flag-only check: an action that ignores the maintenance window.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# Stored with every risk decision (decide.py). Raise it when the rule floor or the guard changes.
RULES_VERSION = "rules-v1"
PRIORITIES = ("P1", "P2", "P3", "P4")
EXPOSED_ZONES = {"internet", "dmz"}
PASSED, CORRECTED, REJECTED = "passed", "corrected", "rejected"
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
# A heuristic, kept simple: a scheme, "www.", or a bare domain with a common TLD followed by "/".
# "version 2.4.1" or "KB5034441." do not match.
URL_TLDS = (
    "com|net|org|io|info|biz|co|me|app|dev|xyz|top|site|online|ru|cn|de|eu|uk|us|gov|edu"
    "|invalid|example|test|local"
)
URL_RE = re.compile(
    rf"https?://|\bwww\.|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:{URL_TLDS})/", re.IGNORECASE
)
URL_REASON = "recommended_action contains a URL: withheld, needs review"

# Maintenance window check (PROJ-11), also a heuristic: one sentence with a change verb and an urgency
# word, and nothing that ties the change to a window or an approval.
_CHANGE_RE = re.compile(
    r"\b(?:patch|update|upgrade|install|flash|reboot|restart)\b", re.IGNORECASE
)
_URGENT_RE = re.compile(
    r"\b(?:immediately|now|right\s+away|at\s+once|today|within\s+24\s+hours|emergency)\b",
    re.IGNORECASE,
)
_PLANNED_RE = re.compile(
    r"\b(?:maintenance\s+windows?|shutdown|vendor|approval|release)\b", re.IGNORECASE
)
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+|\n+")
KEV_REASON = "CVE is in CISA KEV: never lowered below P1"
WINDOW_REASON = "recommended_action ignores the maintenance window: needs review"


def level(p: str) -> int:
    """0 = most urgent (P1) ... 3 = P4."""
    return PRIORITIES.index(p)


def rule_priority(
    cvss: float | None, kev: bool, zone: str | None, criticality: str | None
) -> tuple[str, str]:
    internet = (zone or "") in EXPOSED_ZONES
    exposed = internet or (criticality or "") == "critical"
    # Say WHY the host counts, so the model is not told an internal host is internet-facing
    why_host = (
        ("internet-facing host" if internet else "critical internal host")
        if exposed
        else "host"
    )
    where = f"zone={zone}, criticality={criticality}"
    if kev:
        return "P1", "CVE is in CISA KEV (known exploited)"
    if cvss is None:
        return "P3", "no CVSS score yet; unknown is not treated as low"
    if cvss >= 9.0 and exposed:
        return "P1", f"CVSS {cvss} >= 9.0 on a {why_host} ({where})"
    if cvss >= 7.0 and exposed:
        return "P2", f"CVSS {cvss} >= 7.0 on a {why_host} ({where})"
    if cvss >= 9.0:
        return "P2", f"CVSS {cvss} >= 9.0 on a non-critical internal host ({where})"
    if cvss >= 4.0:
        return "P3", f"CVSS {cvss} >= 4.0"
    return "P4", f"CVSS {cvss} < 4.0"


@dataclass
class GuardResult:
    final_priority: str
    result: str  # passed | corrected | rejected
    needs_review: bool
    reasons: list[str] = field(default_factory=list)


def _norm(s: str) -> str:
    return " ".join(s.split()).casefold()


def guard(
    *,
    cve_id: str,
    host_id: str,
    rule: str,
    controls: list[str],
    output: Any | None,
    error: str | None = None,
    allowed_cve_ids: set[str] | None = None,
    input_fields: set[str] | None = None,
    ot: bool = False,
    patch_window: str | None = None,
    kev: bool = False,
) -> GuardResult:
    """Check one LLM assessment (`output` has the Assessment fields) against the facts.

    `allowed_cve_ids`: CVE ids the text may mention (this CVE + recalled ones).
    `input_fields`: field names (bare and dotted) that were in the prompt (assess.input_fields);
    None skips the cited-fields check.
    `ot`: plant profile; also checks the action against the host's `patch_window`.
    `kev`: the CVE is in CISA KEV; any lowering is reset to the rule priority.
    """
    g = _existing_checks(
        cve_id, host_id, rule, controls, output, error, allowed_cve_ids, kev
    )
    if g.result == REJECTED:
        return g
    flags = review_flags(rule, g.final_priority, output, input_fields)
    if ot and ignores_window(getattr(output, "recommended_action", None), patch_window):
        flags.append(WINDOW_REASON)
    if flags:
        g.needs_review = True
        g.reasons += flags
    return g


def contains_url(text: str | None) -> bool:
    return bool(URL_RE.search(text or ""))


def ignores_window(action: str | None, patch_window: str | None) -> bool:
    """One sentence asks for an urgent change and names no window or approval. Never on a host whose
    patch window allows emergency changes."""
    if re.search(r"\bemergency\b", str(patch_window or ""), re.IGNORECASE):
        return False
    return any(
        _CHANGE_RE.search(s) and _URGENT_RE.search(s) and not _PLANNED_RE.search(s)
        for s in _SENTENCE_END.split(action or "")
    )


def unknown_cited_fields(cited: list[str], input_fields: set[str]) -> list[str]:
    """Entries of `cited` that are not input fields (bare or dotted, case-insensitive), in order."""
    known = {f.casefold() for f in input_fields}
    out: list[str] = []
    for c in cited:
        name = str(c).strip()
        if name.casefold() not in known and name not in out:
            out.append(name)
    return out


def review_flags(
    rule: str, final: str, output: Any, input_fields: set[str] | None
) -> list[str]:
    """The three flag-only checks (PROJ-9). Returns the reasons of the checks that fired."""
    out = []
    if level(rule) - level(final) >= 2:
        out.append(f"raised {rule} -> {final} (2+ levels): needs review")
    if contains_url(getattr(output, "recommended_action", None)):
        out.append(URL_REASON)
    if input_fields is not None:
        unknown = unknown_cited_fields(
            list(getattr(output, "cited_fields", None) or []), input_fields
        )
        if unknown:
            out.append(f"cited_fields not in the input: {', '.join(unknown)}")
    return out


def _existing_checks(
    cve_id: str,
    host_id: str,
    rule: str,
    controls: list[str],
    output: Any | None,
    error: str | None,
    allowed_cve_ids: set[str] | None,
    kev: bool,
) -> GuardResult:
    """Every check that decides the result: identity, priority, rationale, CVE ids, lowering rules."""

    def reject(why: str) -> GuardResult:
        return GuardResult(rule, REJECTED, True, [why, f"rule priority {rule} stands"])

    if output is None:
        return reject(f"no usable model output ({error or 'empty'})")
    if (
        getattr(output, "cve_id", None) != cve_id
        or getattr(output, "host_id", None) != host_id
    ):
        return reject(
            f"identity mismatch: model answered for {getattr(output, 'cve_id', None)} / "
            f"{getattr(output, 'host_id', None)}, expected {cve_id} / {host_id}"
        )
    prio = getattr(output, "priority", None)
    if prio not in PRIORITIES:
        return reject(f"invalid priority {prio!r}")
    rationale = (getattr(output, "rationale", "") or "").strip()
    if not rationale:
        return reject("empty rationale")
    allowed = {c.upper() for c in (allowed_cve_ids or set())} | {cve_id.upper()}
    text = f"{rationale} {getattr(output, 'recommended_action', '') or ''}"
    invented = sorted({m.upper() for m in _CVE_RE.findall(text)} - allowed)
    if invented:
        return reject(
            f"mentions CVE ids that are not in the evidence: {', '.join(invented)}"
        )

    delta = level(prio) - level(rule)  # > 0 means the model lowered the priority
    if delta <= 0:
        return GuardResult(
            prio,
            PASSED,
            False,
            ["raised above rule floor" if delta < 0 else "agrees with rule floor"],
        )

    if kev:
        return GuardResult(
            rule, CORRECTED, False, [KEV_REASON, f"reset to rule priority {rule}"]
        )
    cited = getattr(output, "compensating_control", None) or ""
    valid = {_norm(c) for c in controls}
    if not cited.strip() or _norm(cited) not in valid:
        why = (
            "lowered without citing a compensating control"
            if not cited.strip()
            else f"cited control {cited!r} is not listed for {host_id}"
        )
        return GuardResult(
            rule, CORRECTED, False, [why, f"reset to rule priority {rule}"]
        )
    if delta > 1:
        clamped = PRIORITIES[level(rule) + 1]
        return GuardResult(
            clamped,
            CORRECTED,
            False,
            [f"lowered {rule} -> {prio} exceeds one level", f"clamped to {clamped}"],
        )
    return GuardResult(
        prio, PASSED, False, [f"lowered one level citing control: {cited.strip()}"]
    )
