"""Why is this still open? A read-only explanation for one (CVE, host) pair (PROJ-8).

    python -m cve_triage.explain CVE-… HOST [--json] [--today YYYY-MM-DD]

Deterministic and read-only: no model call, no NVD call, no writes. It reads the current state
(cve.current_findings), the latest risk decision (cve.current_decisions; an approval is never one),
every analysis (with its trust tier) and finding
event of the pair and the host's inventory entry, and prints:

1. the answer in one sentence, 2. the current state, 3. the decision, 4. the facts at the decision,
5. the validity checks, 6. the history (oldest first), 7. the host context.

Every fact carries a source reference: `[src: …]` in Markdown, a `source` field in JSON. Decision
text is free text and is printed as inert plain text (one line, Markdown/HTML characters escaped).
`--today` only moves the date used for the expiry check (default: today in UTC).
See docs/cve-triage/decisions.md.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import UTC, date, datetime
from typing import Any

from cve_triage.assess import host_controls, host_facts, host_hash, software_gone
from cve_triage.db import Store
from cve_triage.decide import ACCEPTED, REVOKED
from cve_triage.matcher import Host, Inventory
from cve_triage.trust import APPROVAL, RULE_ONLY_MODEL

NVD_URL = "https://nvd.nist.gov/vuln/detail/{}"
KEV_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
PRIO_RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}  # lower = more urgent

VALID, EXPIRED, INVALIDATED, NONE = "valid", "expired", "invalidated", "none"
REVOKED_STATUS = "revoked"

# check name -> (title in the output, what a failure means in the answer sentence)
CHECKS = {
    "expiry": ("End date", "expired"),
    "kev": ("KEV", "KEV added"),
    "cvss": ("CVSS", "CVSS raised"),
    "priority": ("Priority", "priority raised"),
    "host": ("Host facts", "host facts changed"),
    "reopened": ("Reopened", "reopened after the decision"),
    # not for a decision without that fact from before migration 008 (PROJ-22)
    "control": ("Control", "compensating control removed"),
    "software": ("Software", "software changed"),
}
# What can't be checked does not count (PROJ-28): the value of a check that fails because the decision
# never stored the fact. It also replaces the text in CHECKS, because nobody saw a change.
PRIORITY_NOT_RECORDED = "accepted priority not recorded"
SOFTWARE_NOT_RECORDED = "accepted software not recorded"
NOT_RECORDED = "not recorded"
NOT_RECORDED_OLD = "not recorded (decision from before migration 008)"
HOST_CONTEXT = (
    ("role", "Role"),
    ("zone", "Zone"),
    ("criticality", "Criticality"),
    ("compensating_controls", "Compensating controls"),
    ("patch_window", "Patch window"),
)


def row_src(table: str, row_id: Any) -> str:
    return f"cve.{table}#{row_id}"


def failure(check: dict[str, Any]) -> str:
    """What a failed check means, for the answer sentence and the weekly digest."""
    if check["value"] in (PRIORITY_NOT_RECORDED, SOFTWARE_NOT_RECORDED):
        return check["value"]
    return CHECKS[check["name"]][1]


def _yes(v: Any) -> str:
    return "yes" if v else "no"


def _day(t: datetime | date | None) -> str:
    if t is None:
        return "unknown"
    if isinstance(t, datetime):
        return t.astimezone(UTC).strftime("%Y-%m-%d")
    return t.isoformat()


def _ts(t: datetime | None) -> str:
    return "unknown" if t is None else t.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _after(t: datetime | None, ref: datetime | None) -> bool:
    return t is not None and ref is not None and t > ref


# ---------------------------------------------------------------- acceptance status


def facts_now(
    state: dict[str, Any],
    inventory: Inventory,
    cve_id: str,
    host_id: str,
    hist: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    """Today's facts of a pair for `acceptance_status`, for the explain tool and the weekly digest.
    `state`: its current finding (kev, cvss); `hist`: its `analyses` and finding `events`, by id."""
    host = next((h for h in inventory.hosts if h.id == host_id), None)
    return {
        "cve_id": cve_id,
        "kev": state["kev"],
        "cvss": state["cvss"],
        "host_hash": host_hash(host_facts(host.meta)) if host else None,
        "host_source": host_source(inventory, host_id),
        "host": host,
        "analyses": hist["analyses"],
        "events": hist["events"],
    }


def acceptance_status(
    decision: dict[str, Any] | None, facts_now: dict[str, Any], today: date
) -> tuple[str, list[dict[str, Any]]]:
    """Status of the pair's latest decision and the checks behind it.

    `decision`: the latest decision event (id, reason, valid_until, created_at, rationale, recorded_by)
    or None.
    `facts_now`: cve_id, kev, cvss, host_hash, host_source, the inventory entry `host` (None if it
    is gone), and the pair's `analyses` (id, created_at, final_priority) and finding `events`
    (id, event).
    Returns (status, checks); each check: name, title, passed, value, source.
    Order: none, revoked, expired (failed checks still listed), invalidated, valid."""
    if decision is None:
        return NONE, []
    if decision["reason"] == REVOKED:
        return REVOKED_STATUS, []
    rationale = decision.get("rationale") or {}
    base = rationale.get("basis") or {}
    dec_src = row_src("finding_events", decision["id"])
    checks: list[dict[str, Any]] = []

    def check(name: str, passed: bool, value: str, source: str) -> None:
        checks.append(
            {
                "name": name,
                "title": CHECKS[name][0],
                "passed": passed,
                "value": value,
                "source": source,
            }
        )

    until = decision["valid_until"]
    check(
        "expiry",
        until is not None and until >= today,
        f"valid until {_day(until)}, today {today.isoformat()}",
        dec_src,
    )
    kev_then, kev_now = bool(base.get("kev")), bool(facts_now.get("kev"))
    check(
        "kev",
        not (kev_now and not kev_then),
        f"at decision {'in KEV' if kev_then else 'not in KEV'}, now {'in KEV' if kev_now else 'not in KEV'}",
        KEV_URL,
    )
    cvss_then, cvss_now = base.get("cvss"), facts_now.get("cvss")
    raised = cvss_now is not None and (cvss_then is None or cvss_now > cvss_then)
    check(
        "cvss",
        not raised,
        f"at decision {cvss_then if cvss_then is not None else 'none'}, now {cvss_now if cvss_now is not None else 'none'}",
        NVD_URL.format(facts_now["cve_id"]),
    )
    prio_then = base.get("final_priority")
    later = [
        a
        for a in facts_now.get("analyses") or []
        if _after(a.get("created_at"), decision["created_at"])
    ]
    higher = [
        a
        for a in later
        if prio_then in PRIO_RANK
        and PRIO_RANK.get(a["final_priority"], 9) < PRIO_RANK[prio_then]
    ]
    if not prio_then:
        value, source = PRIORITY_NOT_RECORDED, dec_src
    elif higher:
        value = f"at decision {prio_then}, later analysis {higher[0]['final_priority']}"
        source = row_src("analyses", higher[0]["id"])
    elif later:
        value = (
            f"at decision {prio_then}, latest analysis {later[-1]['final_priority']}"
        )
        source = row_src("analyses", later[-1]["id"])
    else:
        value = f"at decision {prio_then}, no analysis since"
        source = row_src("analyses", base.get("analysis_id"))
    check("priority", bool(prio_then) and not higher, value, source)
    hash_then, hash_now = base.get("host_hash"), facts_now.get("host_hash")
    check(
        "host",
        hash_now is not None and hash_now == hash_then,
        "unchanged"
        if hash_now is not None and hash_now == hash_then
        else (
            "host not in the inventory"
            if hash_now is None
            else "changed since the decision"
        ),
        facts_now["host_source"],
    )
    reopened = [
        e
        for e in facts_now.get("events") or []
        if e["event"] == "reopened" and e["id"] > decision["id"]
    ]
    check(
        "reopened",
        not reopened,
        f"reopened on {_day(reopened[0].get('created_at'))}"
        if reopened
        else "not since the decision",
        row_src("finding_events", reopened[0]["id"]) if reopened else dec_src,
    )
    host: Host | None = facts_now.get("host")
    if rationale.get("control"):
        listed = host is not None and rationale["control"] in host_controls(host)
        check(
            "control",
            listed,
            "host not in the inventory"
            if host is None
            else "still listed for the asset"
            if listed
            else "no longer listed for the asset",
            facts_now["host_source"],
        )
    stored = base.get("software")
    if isinstance(stored, list):
        gone = software_gone(stored, host)
        check(
            "software",
            not gone,
            "host not in the inventory"
            if host is None
            else f"{len(gone)} of {len(stored)} CPE names no longer in the inventory entry"
            if gone
            else "unchanged",
            facts_now["host_source"],
        )
    elif decision.get("recorded_by"):  # without a login: from before migration 008
        check("software", False, SOFTWARE_NOT_RECORDED, dec_src)
    if not checks[0]["passed"]:
        return EXPIRED, checks
    if any(not c["passed"] for c in checks):
        return INVALIDATED, checks
    return VALID, checks


# ---------------------------------------------------------------- the explanation


def fact(name: str, value: Any, source: str, plain: bool = False) -> dict[str, Any]:
    """One fact; `plain` marks free text that Markdown must print inert."""
    return {"name": name, "value": value, "source": source, "plain": plain}


def host_source(inventory: Inventory, host_id: str) -> str:
    return f"{inventory.path or 'inventory'}#{host_id}"


def unknown(cve_id: str, host_id: str, today: date) -> dict[str, Any]:
    return {
        "cve_id": cve_id,
        "host_id": host_id,
        "today": today.isoformat(),
        "known": False,
        "answer": {"text": "Unknown pair", "source": "cve.current_findings"},
    }


def explain(
    store: Store, inventory: Inventory, cve_id: str, host_id: str, today: date
) -> dict[str, Any]:
    """The whole explanation as data (the JSON output). Reads only."""
    state = store.pair_state(cve_id, host_id)
    if state is None:
        return unknown(cve_id, host_id, today)
    decision = store.current_decision(cve_id, host_id)
    hist = store.pair_history(cve_id, host_id)
    return explanation(state, decision, hist, inventory, cve_id, host_id, today)


def explanation(
    state: dict[str, Any],
    decision: dict[str, Any] | None,
    hist: dict[str, list[dict[str, Any]]],
    inventory: Inventory,
    cve_id: str,
    host_id: str,
    today: date,
) -> dict[str, Any]:
    """The explanation of a known pair from what the store returned. Reads nothing (PROJ-31)."""
    facts = facts_now(state, inventory, cve_id, host_id, hist)
    a_src = row_src("analyses", state["analysis_id"])
    retire_ev = next(
        (e for e in reversed(hist["events"]) if e["event"] == "retired"), None
    )
    is_open = state["status"] == "open"

    status: str | None = None
    checks: list[dict[str, Any]] = []
    if is_open:
        status, checks = acceptance_status(decision, facts, today)
    return {
        "cve_id": cve_id,
        "host_id": host_id,
        "today": today.isoformat(),
        "known": True,
        "status": state["status"],
        "acceptance_status": status,
        "answer": answer(state, decision, status, checks, retire_ev),
        "current_state": current_state(state, cve_id, a_src, retire_ev),
        "decision": decision_facts(decision),
        "facts_at_decision": facts_at_decision(decision),
        "validity_checks": checks,
        "history": history(hist),
        "host_context": host_context(facts["host"], facts["host_source"]),
    }


def answer(
    state: dict[str, Any],
    decision: dict[str, Any] | None,
    status: str | None,
    checks: list[dict[str, Any]],
    retire_ev: dict[str, Any] | None,
) -> dict[str, Any]:
    if state["status"] != "open":
        src = (
            row_src("finding_events", retire_ev["id"])
            if retire_ev
            else "cve.current_findings"
        )
        return {
            "text": f"Not open: retired on {_day(state['retired_at'])} ({state['retire_reason']})",
            "source": src,
        }
    if decision is None or status == NONE:
        return {
            "text": f"Open: no recorded decision; still affected, latest priority "
            f"{state['final_priority']}, deferred: {_yes(state['deferred'])}",
            "source": row_src("analyses", state["analysis_id"]),
        }
    src = row_src("finding_events", decision["id"])
    if status == REVOKED_STATUS:
        text = f"Open: acceptance revoked by {decision['actor']} on {_day(decision['created_at'])}"
    elif status == EXPIRED:
        text = f"Open: acceptance expired on {_day(decision['valid_until'])}"
    elif status == INVALIDATED:
        failed = [failure(c) for c in checks if not c["passed"]]
        text = f"Open: acceptance no longer valid ({', '.join(failed)})"
    else:
        gap = without_control(decision.get("rationale") or {})
        text = (
            f"Open: risk accepted by {decision['actor']} until {_day(decision['valid_until'])} "
            f"(valid{', without a compensating control' if gap else ''})"
        )
    return {"text": text, "source": src, "actor": decision["actor"]}


def current_state(
    state: dict[str, Any], cve_id: str, a_src: str, retire_ev: dict[str, Any] | None
) -> list[dict[str, Any]]:
    out = [fact("Status", state["status"], a_src)]
    if state["status"] != "open":
        out[0]["source"] = (
            row_src("finding_events", retire_ev["id"])
            if retire_ev
            else "cve.current_findings"
        )
        out.append(
            fact(
                "Retired",
                f"{_day(state['retired_at'])} ({state['retire_reason']})",
                out[0]["source"],
            )
        )
    cvss = state["cvss"]
    return out + [
        fact(
            "Final priority",
            f"{state['final_priority']} (rule priority {state['rule_priority']})",
            a_src,
        ),
        fact("Guard result", state["guard_result"], a_src),
        fact("Needs review", _yes(state["needs_review"]), a_src),
        fact("Deferred", _yes(state["deferred"]), a_src),
        fact("Route", state["route"], a_src),
        fact("CVSS", "none" if cvss is None else cvss, NVD_URL.format(cve_id)),
        fact("KEV", _yes(state["kev"]), KEV_URL),
    ]


def without_control(rationale: dict[str, Any]) -> bool:
    """The acceptance says why it has no control. False for an old one, which says nothing."""
    return not rationale.get("control") and bool(rationale.get("no_control_reason"))


def control_text(rationale: dict[str, Any]) -> str:
    if rationale.get("control"):
        return rationale["control"]
    if without_control(rationale):
        return f"none (gap): {rationale['no_control_reason']}"
    return NOT_RECORDED_OLD


def decision_facts(decision: dict[str, Any] | None) -> dict[str, Any] | None:
    if decision is None:
        return None
    r = decision.get("rationale") or {}
    src = row_src("finding_events", decision["id"])
    accepted = decision["reason"] == ACCEPTED
    login = fact("Login", decision.get("recorded_by") or NOT_RECORDED_OLD, src)
    facts = [fact("Decision", decision["reason"], src)]
    if accepted:
        facts += [
            fact("Option considered", o, src, plain=True)
            for o in r.get("options") or []
        ]
        facts += [
            fact("Risk accepted", r.get("risk") or "", src, plain=True),
            fact("Compensating control", control_text(r), src, plain=True),
            fact("Accepted by", decision["actor"], src, plain=True),
            login,
            fact("Valid until", _day(decision["valid_until"]), src),
        ]
    else:
        facts += [fact("Revoked by", decision["actor"], src, plain=True), login]
    facts += [
        fact("Recorded at", _ts(decision["created_at"]), src),
        fact("Note", r.get("note") or "none", src, plain=bool(r.get("note"))),
    ]
    return {"synthetic": bool(r.get("synthetic")), "facts": facts}


def facts_at_decision(decision: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The frozen facts of the decision (`rationale.basis`), all printed inert. What the decision
    did not store reads `not recorded`."""
    if decision is None:
        return []
    base = (decision.get("rationale") or {}).get("basis") or {}

    def stored(key: str) -> Any:
        value = base.get(key)
        return NOT_RECORDED if value is None else value

    cvss = "none" if "cvss" in base and base["cvss"] is None else stored("cvss")
    kev = _yes(base["kev"]) if base.get("kev") is not None else NOT_RECORDED
    software = stored("software")
    if isinstance(software, list):
        software = ", ".join(str(c) for c in software) or "none"
    rule = base.get("rule") or {}
    rule_text = (
        f"{rule['version']}: {rule['priority']}, {rule['reason']}"
        if {"version", "priority", "reason"} <= set(rule)
        else NOT_RECORDED
    )
    # an analysis row names a prompt version even when no model was asked
    prompt = (
        "not used (rule only)"
        if base.get("model") == RULE_ONLY_MODEL
        else stored("prompt_version")
    )
    src = row_src("finding_events", decision["id"])
    return [
        fact(name, value, src, plain=True)
        for name, value in (
            ("CVSS", cvss),
            ("KEV", kev),
            ("Software", software),
            ("Rule", rule_text),
            ("Final priority", stored("final_priority")),
            ("Guard result", stored("guard_result")),
            ("Model", stored("model")),
            ("Prompt version", prompt),
            ("Analysis", stored("analysis_id")),
        )
    ]


def history(hist: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Every analysis and finding event, oldest first. At the same time: state events, then
    analyses (a run writes them in that order), then decisions (made on an existing analysis)."""
    items: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    for a in hist["analyses"]:
        src = [row_src("analyses", a["id"]), row_src("runs", a["run_id"])]
        if a.get("langsmith_trace"):
            src.append(a["langsmith_trace"])
        items.append(
            (
                (a.get("created_at") or datetime.min.replace(tzinfo=UTC), 1, a["id"]),
                {
                    "date": _ts(a.get("created_at")),
                    "kind": "analysis",
                    "value": f"final priority {a['final_priority']}, guard {a['guard_result']}, "
                    f"run {a['run_id']}, tier {a.get('tier') or 'unknown'}",
                    "source": ", ".join(src),
                    "actor": None,
                    "tier": a.get("tier"),
                },
            )
        )
    for e in hist["events"]:
        src = [row_src("finding_events", e["id"])]
        if e.get("run_id") is not None:
            src.append(row_src("runs", e["run_id"]))
        items.append(
            (
                (
                    e.get("created_at") or datetime.min.replace(tzinfo=UTC),
                    2 if e["event"] == "decision" else 0,
                    e["id"],
                ),
                {
                    "date": _ts(e.get("created_at")),
                    "kind": e["event"],
                    "value": f"approved analysis #{(e.get('rationale') or {}).get('analysis_id')}"
                    if e["reason"] == APPROVAL
                    else e["reason"],
                    "source": ", ".join(src),
                    "actor": e.get("actor"),
                    **(
                        {"login": e.get("recorded_by")}
                        if e["event"] == "decision"
                        else {}
                    ),
                },
            )
        )
    return [item for _, item in sorted(items, key=lambda t: t[0])]


def host_context(host: Any, hsrc: str) -> list[dict[str, Any]]:
    if host is None:
        return [fact("Host", "not in the inventory", hsrc)]
    out = []
    for key, title in HOST_CONTEXT:
        v = host.meta.get(key)
        if isinstance(v, list):
            v = "; ".join(str(x) for x in v) or "none"
        out.append(fact(title, "none" if v in (None, "") else v, hsrc))
    return out


# ---------------------------------------------------------------- Markdown


_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>#|!&~])")


def plain(text: Any) -> str:
    """Free text as inert Markdown: one line, Markdown/HTML control characters escaped, so it
    cannot add a heading, list item, link, HTML or a fake `[src: …]`."""
    return _MD_SPECIAL.sub(r"\\\1", " ".join(str(text).split()))


def _line(f: dict[str, Any]) -> str:
    value = plain(f["value"]) if f.get("plain") else f["value"]
    return f"- {f['name']}: {value} [src: {f['source']}]"


def render(r: dict[str, Any]) -> str:
    title = f"# Why is {r['cve_id']} still open on {plain(r['host_id'])}?"
    ans = r["answer"]
    text = ans["text"]
    if ans.get("actor"):  # the actor is free text: print it inert
        text = text.replace(ans["actor"], plain(ans["actor"]), 1)
    lines = [title, "", f"**Answer:** {text} [src: {ans['source']}]"]
    if not r["known"]:
        return "\n".join(lines) + "\n"
    lines += ["", "## Current state", *(_line(f) for f in r["current_state"])]
    lines += ["", "## Decision"]
    d = r["decision"]
    if d is None:
        lines.append("No decision recorded for this pair.")
    else:
        if d["synthetic"]:
            lines.append("(synthetic demo decision)")
        lines += [_line(f) for f in d["facts"]]
        lines += ["", "## Facts at the decision"]
        lines += [_line(f) for f in r["facts_at_decision"]]
    lines += ["", "## Validity checks"]
    if r["status"] != "open":
        lines.append("Not evaluated: the pair is not open.")
    elif not r["validity_checks"]:
        lines.append(f"Not evaluated: acceptance status {r['acceptance_status']}.")
    for c in r["validity_checks"]:
        result = "passed" if c["passed"] else "FAILED"
        lines.append(f"- {c['title']}: {result} ({c['value']}) [src: {c['source']}]")
    lines += ["", "## History (oldest first)"]
    for h in r["history"]:
        by = f" by {plain(h['actor'])}" if h.get("actor") else ""
        by += f" (login {h['login']})" if h.get("login") else ""
        lines.append(
            f"- {h['date']} {h['kind']}: {h['value']}{by} [src: {h['source']}]"
        )
    lines += ["", "## Host context", *(_line(f) for f in r["host_context"])]
    return "\n".join(lines) + "\n"


def as_json(r: dict[str, Any]) -> str:
    def strip(f: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in f.items() if k != "plain"}

    out = dict(r)
    for key in ("current_state", "facts_at_decision", "host_context"):
        if key in out:
            out[key] = [strip(f) for f in out[key]]
    if out.get("decision"):
        out["decision"] = {
            **out["decision"],
            "facts": [strip(f) for f in out["decision"]["facts"]],
        }
    out["answer"] = {k: v for k, v in out["answer"].items() if k != "actor"}
    return json.dumps(out, indent=2, default=str)


# ---------------------------------------------------------------- CLI


def main(
    argv: list[str] | None = None,
    store: Store | None = None,
    inventory: Inventory | None = None,
) -> int:
    """Exit 0 with the explanation; exit 1 with "Unknown pair" for a pair with no analysis."""
    ap = argparse.ArgumentParser(
        prog="python -m cve_triage.explain",
        description="Why is this CVE still open on this host? Read-only.",
    )
    ap.add_argument("cve", help="CVE id, e.g. CVE-2026-1001")
    ap.add_argument("host", help="host id from the inventory")
    ap.add_argument("--json", action="store_true", help="JSON instead of Markdown")
    ap.add_argument(
        "--today",
        type=date.fromisoformat,
        help="date for the expiry check (YYYY-MM-DD, default today in UTC)",
    )
    args = ap.parse_args(argv)
    today = args.today or datetime.now(UTC).date()
    close = None
    if store is None:  # same checks as the triage job, before anything else
        from cve_triage.db import open_agent_store

        pg = open_agent_store()
        store, close = pg, pg.close
    try:
        if inventory is None:
            from cve_triage.triage import DEFAULT_INVENTORY

            inventory = Inventory.load(os.getenv("CVE_INVENTORY") or DEFAULT_INVENTORY)
        result = explain(store, inventory, args.cve, args.host, today)
    finally:
        if close is not None:
            close()
    print(
        as_json(result) if args.json else render(result),
        end="" if not args.json else "\n",
    )
    return 0 if result["known"] else 1


if __name__ == "__main__":
    sys.exit(main())
