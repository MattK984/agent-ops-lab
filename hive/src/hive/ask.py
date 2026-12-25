r"""Ask the shared memory (PROJ-16). Read-only, no model.

    python -m hive.ask overview
    python -m hive.ask asset ra-gw-01
    python -m hive.ask cve CVE-2024-39570 --as-of 2026-12-22T13:00Z
    python -m hive.ask supplier lindtal --tier source,approved
    python -m hive.ask changes --since 2027-01-18T00:00+01:00 --json
    python -m hive.ask briefing --asset plc-press-01 --supplier auental --cve CVE-2024-5535 \
        --from 2027-01-19T10:00+01:00 --to 2027-01-19T12:00+01:00

Markdown with the source row and the trust tier on every line, or JSON with everything. Text from outside is
printed inert.

Exit codes: 0 answered · 1 refused to start or no database · 2 wrong arguments · 3 not in the memory."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, TextIO

from hive import times
from hive.facts import (
    ACCESS_GRANTED,
    ANALYSIS_APPROVED,
    ASSESSED_ON,
    ASSET,
    CVE,
    DECIDED,
    DOCUMENT,
    FINDING_STATE,
    HAS_PROPERTIES,
    NAMES,
    RISK_DECISION,
    SENT_BY,
    TIERS,
)
from hive.memory import Memory
from hive.questions import (
    EXPLAIN,
    MAX_ASKED,
    PRIORITIES,
    Answer,
    Asker,
    Briefing,
    moved,
)
from hive.sources.inventory import FIELDS
from hive.suppliers import Suppliers
from hive.text import address, inert

EXIT_ERROR, EXIT_USAGE, EXIT_NOT_FOUND = 1, 2, 3
OTHERS_SHOWN = 10
P1_SHOWN = 30  # in the overview only: every other list keeps every P1
NOT_FOUND = "not found in the memory"
CLAIM = "the supplier's claim, not a checked fact"
SHOWN_ONLY = " among the facts shown"
STEPS = {"no_action": "no action", "manual": "manual (handle by hand)"}
VERDICTS = {"approve": "approved", "reject": "rejected"}


# ---------------------------------------------------------------- one fact as one line


def ref(item: Answer) -> str:
    return f"[{item['source']}, {item['tier']}]"


def _when(value: str | None) -> str:
    return times.show(datetime.fromisoformat(value)) if value else "not stated"


def _text(item: Answer, name: str) -> str:
    return inert(item["untrusted_text"].get(name) or "")


def _assessment(item: Answer) -> str:
    v = item["value"]
    state = ""
    if item.get("state"):
        state = f", {item['state']}"
    if gone := item.get("retired_by"):
        reason = gone["value"]["reason"].replace("_", " ")
        state += f" since {_when(gone['known_at'])} ({reason}, {gone['source']})"
    action = _text(item, "recommended_action")
    return f"{v['final_priority']} {_pair(item)}{state} ({_priority_notes(v)})" + (
        f": {action}" if action else ""
    )


def _pair(item: Answer) -> str:
    return f"{item['subject']['key']} on {inert(item['object']['key'])}"


def _priority_notes(v: Answer, origin: str | None = None) -> str:
    """Where the priority comes from."""
    notes = [origin or f"rule {v['rule_priority']}"]
    if v["guard_result"] == "rejected":
        notes.append("model output rejected, rule priority shown")
    else:
        notes.append(f"guard {v['guard_result']}")
    notes += [n.replace("_", " ") for n in ("needs_review", "deferred") if v[n]]
    return ", ".join(notes)


def _why(item: Answer, pointer: bool = True) -> list[str]:
    """The line below an open P1 or P2: the reason of its rule, what the guard did, and whether the model
    changed the priority. `pointer`: also where to look for the model's reasoning."""
    v, reason = item["value"], item["reason"]
    if v["final_priority"] not in ("P1", "P2") or item.get("state") == "retired":
        return []
    if item["reason_hidden"]:
        return []
    if reason is None:
        return ["  - why: no reason is stored for this assessment"]
    text = f"why: rule {v['rule_priority']}: {inert(reason['value']['rule_reason'])}"
    if guard := reason["value"]["guard_reasons"]:
        text += "; guard: " + "; ".join(inert(r) for r in guard)
    if change := moved(v):
        text += (
            f"; {change} by the model from {v['rule_priority']}, its reasoning is not in "
            "the memory"
        )
        if pointer:
            command = EXPLAIN.format(item["subject"]["key"], item["object"]["key"])
            text += (
                " (the dashboard shows it for the latest assessment; state and history: "
                f"{address(command)})"
            )
    return [line(reason, text, "  ")]


def _finding(item: Answer) -> list[str]:
    return [line(item), *_why(item)]


def _finding_state(item: Answer) -> str:
    v = item["value"]
    return (
        f"{item['subject']['key']} on {inert(item['object']['key'])}: finding {v['state']} "
        f"({v['reason'].replace('_', ' ')})"
    )


def _risk_decision(item: Answer) -> str:
    v = item["value"]
    text = (
        f"{item['subject']['key']} on {inert(item['object']['key'])}: risk "
        f"{'accepted' if v['decision'] == 'accepted' else 'acceptance revoked'} by "
        f"{_text(item, 'actor')}"
    )
    if v["valid_until"]:
        text += f" until {v['valid_until']}"
    return text + (" (synthetic)" if v["synthetic"] else "")


def _properties(item: Answer) -> str:
    v, kind = item["value"], item["subject"]["kind"]
    if kind == ASSET:
        parts = "; ".join(f"{name}: {text}" for name, text in asset_properties(item))
        return f"{inert(item['subject']['key'])}: {parts}"
    if kind == CVE:
        return f"{item['subject']['key']}: " + "; ".join(cve_properties(item))
    if kind == DOCUMENT:
        doc_type = (v["doc_type"] or "type not read").replace("_", " ")
        step = STEPS.get(v["next_step"], v["next_step"]) or "none, no proposal"
        rule = f" ({inert(v['rule'])})" if v["rule"] else ""
        return f"{_text(item, 'file_name')}: {doc_type}, next step: {step}{rule}"
    published = _when(v["published"])
    url = item["untrusted_text"]["url"]
    return f"{_text(item, 'title')} ({inert(v['source'])}, {published}) {address(url)}"


def _subject(item: Answer) -> str:
    kind, key = item["subject"]["kind"], item["subject"]["key"]
    return f"document {key[:12]}" if kind == DOCUMENT else f"news item {key}"


def _access(item: Answer) -> str:
    who = _text(item, "supplier_name") or inert(item["subject"]["key"])
    start, end = _when(item["valid_from"]), _when(item["valid_until"])
    if start[:10] == end[:10] and start[16:] == end[16:]:
        start, end = start[:16], end[11:]
    session = f" ({item['session']})" if item.get("session") else ""
    return f"{who} on {inert(item['object']['key'])}: {start} to {end}{session}"


SENTENCES: dict[str, Callable[[Answer], str]] = {
    ASSESSED_ON: _assessment,
    FINDING_STATE: _finding_state,
    RISK_DECISION: _risk_decision,
    ANALYSIS_APPROVED: lambda i: (
        f"{i['subject']['key']} on {inert(i['object']['key'])}: analysis "
        f"cve.analyses#{i['value']['analysis_id']} approved"
    ),
    HAS_PROPERTIES: _properties,
    SENT_BY: lambda i: f"{_subject(i)} sent by {_sender(i)}",
    NAMES: lambda i: f"{_subject(i)} names {inert(i['object']['key'])}",
    DECIDED: lambda i: f"{_subject(i)} {_decided(i)}",
    ACCESS_GRANTED: lambda i: f"remote access granted: {_access(i)}",
}


def line(item: Answer, text: str | None = None, indent: str = "") -> str:
    shown = SENTENCES[item["predicate"]](item) if text is None else text
    return f"{indent}- {shown} {ref(item)}"


def _sender(item: Answer) -> str:
    """The name from the list, and the one in the document if it is another."""
    written = _text(item, "name")
    listed = _text(item, "supplier_name") or written
    out = listed if listed == written else f"{listed} (in the document: {written})"
    return out + (" (unmatched)" if item["value"]["unmatched"] else "")


def _decided(item: Answer) -> str:
    return f"{VERDICTS[item['value']['decision']]} by the operator on {_when(item['known_at'])}"


def asset_properties(item: Answer) -> list[tuple[str, str]]:
    """In the order of the inventory reader: Postgres does not keep the order of the keys in a jsonb value."""
    out = []
    for name in (*FIELDS, "installed"):
        v = item["value"].get(name)
        if name == "installed":
            v = [f"{s['product']} {s['version']}".strip() for s in v]
        if isinstance(v, bool):
            v = "yes" if v else "no"
        if isinstance(v, list):
            v = "; ".join(v) or "none"
        out.append((name.replace("_", " "), "not stated" if v is None else inert(v)))
    return out


def cve_properties(item: Answer) -> list[str]:
    severity = item["value"]["severity"]
    cvss, kev = _cvss_and_kev(item)
    return [cvss + (f", {inert(severity)}" if severity else ""), kev]


def _cvss_and_kev(item: Answer) -> tuple[str, str]:
    v = item["value"]
    return (
        "no CVSS score" if v["cvss"] is None else f"CVSS {v['cvss']}",
        f"in CISA KEV since {v['kev_added']}" if v["kev_added"] else "not in CISA KEV",
    )


# ---------------------------------------------------------------- sections


def _section(title: str, lines: list[str]) -> list[str]:
    return ["", f"## {title}", *(lines or ["none"])]


def _shortened(items: list[Answer], lines: Callable[[Answer], list[str]]) -> list[str]:
    """Every P1, then at most 10 others."""
    p1 = [i for i in items if i["value"].get("final_priority") == "P1"]
    p1 = [i for i in p1 if i.get("state") != "retired"]
    others = [i for i in items if i not in p1]
    out = [text for i in p1 + others[:OTHERS_SHOWN] for text in lines(i)]
    if (more := len(others) - OTHERS_SHOWN) > 0:
        out.append(f"- and {more} more, not shown here")
    return out


def _counts(counts: dict[str, int]) -> str:
    return ", ".join(f"{counts[p]} {p}" for p in PRIORITIES)


def _findings(answer: Answer, title: str, filtered: bool) -> list[str]:
    found = answer["findings"]
    retired = sum(i["state"] == "retired" for i in found["list"])
    head = f"{_counts(found['open'])} open" + (
        f"; {retired} retired" if retired else ""
    )
    if filtered:  # "0 P1" must not look like the whole truth
        head += SHOWN_ONLY
    if not found["list"]:
        return _section(title, ["none" + (SHOWN_ONLY if filtered else "")])
    lines = _shortened(found["list"], _finding)
    return ["", f"## {title}", head, "", *lines]


def _risk_decisions(answer: Answer) -> list[str]:
    lines = []
    for i in answer["risk_decisions"]:
        lines.append(line(i))
        details = [("risk", _text(i, "risk")), ("note", _text(i, "note"))]
        options = i["untrusted_text"].get("options") or []
        details += [("option considered", inert(o)) for o in options]
        lines += [line(i, f"{name}: {text}", "  ") for name, text in details if text]
        lines.append(f"  - does it still hold? Ask `{i['still_valid_check']}`")
    return _section("Risk decisions", lines)


def _document(d: Answer) -> list[str]:
    lines = []
    undecided = "" if d["decision"] else ", no decision yet"
    if p := d["properties"]:
        lines.append(line(p, _properties(p) + undecided))
    else:
        lines.append(f"- document {d['document'][:12]} (details are hidden)")
    if s := d["sent_by"]:
        lines.append(line(s, f"sent by {_sender(s)}, as stated in the document", "  "))
    if named := d["names"]:
        keys = ", ".join(inert(i["object"]["key"]) for i in named)
        lines.append(line(named[0], f"names {keys}: {CLAIM}", "  "))
    if decided := d["decision"]:
        lines.append(line(decided, _decided(decided), "  "))
    return lines


def _documents(answer: Answer) -> list[str]:
    return _section("Documents", _shortened_groups(answer["documents"], _document))


def _shortened_groups(
    groups: list[Answer], lines: Callable[[Answer], list[str]]
) -> list[str]:
    """Lists without priorities, oldest first: only the last 10 if there are more."""
    shown = groups[-OTHERS_SHOWN:]
    out = [text for g in shown for text in lines(g)]
    if more := len(groups) - len(shown):
        out.append(f"- and {more} older ones, not shown here")
    return out


def _access_section(answer: Answer) -> list[str]:
    items = answer["access_granted"]
    lines = _shortened_groups(items, lambda i: [line(i, _access(i))])
    return _section("Remote access granted", lines)


def _news_item(n: Answer) -> list[str]:
    named = ", ".join(i["object"]["key"] for i in n["names"])
    return [line(n["properties"], f"{_properties(n['properties'])} names {named}")]


def _news(answer: Answer, title: str) -> list[str]:
    return _section(title, _shortened_groups(answer["news"], _news_item))


def _property_lines(item: Answer | None, texts: list[str]) -> list[str]:
    if item is None:
        return _section("Properties", ["not known at that time"])
    return _section("Properties", [line(item, text) for text in texts])


# ---------------------------------------------------------------- the six answers


def _overview_answer(a: Answer, filtered: bool) -> list[str]:
    head = f"{_counts(a['open'])} open{SHOWN_ONLY if filtered else ''}; "
    head += "1 asset" if len(a["assets"]) == 1 else f"{len(a['assets'])} assets"
    nothing = ["none" + (SHOWN_ONLY if filtered else "")]
    p1 = [_p1_line(i) for i in a["open_p1"][:P1_SHOWN]]
    if (more := len(a["open_p1"]) - P1_SHOWN) > 0:
        p1.append(
            f"- and {more} more, not shown here; `about_asset` (or `ask asset`) shows every open P1 "
            "of one asset"
        )
    suppliers = [
        line(s["named_by"][-1], f"{s['supplier']}: {_text(s, 'supplier_name')}")
        for s in a["suppliers"]
    ]
    return [
        *_section("Open findings", [head, *_p1_counts(a, filtered)]),
        *_section("Assets", [_asset_line(x, filtered) for x in a["assets"]]),
        *_section("Open P1, known exploited first", p1 or nothing),
        *_section("Suppliers", suppliers or nothing),
    ]


def _p1_counts(a: Answer, filtered: bool) -> list[str]:
    """Where the KEV date is missing, the line says so: it must not read as "not in KEV"."""
    counts, total = a["p1"], len(a["open_p1"])
    if not total:
        return []
    parts, unclear = [], counts["kev_not_known_or_hidden"]
    if unclear < total:
        parts.append(f"{counts['in_kev']} of {total} open P1 are in CISA KEV")
    if unclear:
        parts.append(f"KEV date not known or hidden for {unclear} of {total} open P1")
    parts.append(f"{counts['raised_by_model']} were raised to P1 by the model")
    return ["", "; ".join(parts) + (SHOWN_ONLY if filtered else "")]


def _p1_line(i: Answer) -> str:
    """Two references, each after the part it belongs to."""
    if p := i["properties"]:
        about = f"{', '.join(_cvss_and_kev(p))} {ref(p)}"
    else:
        unknown = "hidden" if i["properties_hidden"] else "not known at that time"
        about = f"CVSS and KEV {unknown}"
    v = i["value"]
    origin = "P1 by the rule"
    if moved(v):
        origin = f"raised to P1 by the model from {v['rule_priority']}"
    return line(i, f"{_pair(i)}: {about}; {_priority_notes(v, origin)}")


def _asset_line(a: Answer, filtered: bool) -> str:
    """The reference is the one of the properties. The counts come from many rows and have none."""
    counts = f"{_counts(a['open'])} open" + (SHOWN_ONLY if filtered else "")
    if p := a["properties"]:
        known = dict(asset_properties(p))
        about = f"{known['role']}, criticality {known['criticality']}"
        return line(p, f"{inert(a['asset'])}: {about}: {counts}")
    unknown = "hidden" if a["properties_hidden"] else "not known at that time"
    return f"- {inert(a['asset'])}: properties {unknown}: {counts}"


def _asset_answer(a: Answer, filtered: bool) -> list[str]:
    p = a["properties"]
    texts = [f"{n}: {v}" for n, v in asset_properties(p)] if p else []
    return [
        *_property_lines(p, texts),
        *_findings(a, "Findings", filtered),
        *_risk_decisions(a),
        *_documents(a),
        *_access_section(a),
        *_news(a, "News on open CVEs"),
    ]


def _cve_answer(a: Answer, filtered: bool) -> list[str]:
    p = a["properties"]
    return [
        *_property_lines(p, cve_properties(p) if p else []),
        *_findings(a, "Assessed on", filtered),
        *_risk_decisions(a),
        *_section("Approved analyses", [line(i) for i in a["approvals"]]),
        *_documents(a),
        *_news(a, "News"),
    ]


def _supplier_answer(a: Answer, filtered: bool) -> list[str]:
    assets, p1 = [], []
    for entry in a["assets"]:
        count = len(entry["open_p1"])
        text = f"{count} open P1" if count else "no open P1"
        text += SHOWN_ONLY if filtered else ""
        sources = ", ".join(dict.fromkeys(ref(i) for i in entry["linked_by"]))
        assets.append(f"- {inert(entry['asset'])}: {text} {sources}")
        p1 += [text for i in entry["open_p1"] for text in _finding(i)]
    return [
        *_documents(a),
        *_section("Assets named or accessed", assets),
        *_access_section(a),
        *_section("Open P1 on these assets", p1),
    ]


def _changes_answer(a: Answer, filtered: bool) -> list[str]:
    facts = a["facts"]
    kinds = Counter(i["predicate"] for i in facts)
    priorities = Counter(
        i["value"]["final_priority"] for i in facts if i["predicate"] == ASSESSED_ON
    )
    lines = [f"{n} {kind.replace('_', ' ')}" for kind, n in sorted(kinds.items())]
    if priorities:
        lines.append(f"assessments: {_counts(priorities)}")
    return [
        *_section("New facts", [", ".join(lines)] if lines else []),
        "",
        *_shortened(facts, _change),
    ]


def _change(item: Answer) -> list[str]:
    why = _why(item, pointer=False) if item["predicate"] == ASSESSED_ON else []
    return [line(item, f"{_when(item['known_at'])}: {sentence(item)}"), *why]


def _briefing_answer(a: Answer, filtered: bool) -> list[str]:
    """Facts only. What follows from them is not said here."""
    assets, server = a["assets"], a["remote_access_server"]
    counts = [_p1_count(x, x["remote_access_server"], filtered) for x in assets]
    exploited = [
        text for x in assets for text in _exploited(x, x["remote_access_server"])
    ]
    if server and server["found"]:
        counts.append(_p1_count(server, True, filtered))
        exploited.append(_exploited_count(server, True))
    elif server:
        counts.append(f"- {server['asset']}, the remote access server: {NOT_FOUND}")
    return [
        *_section("Open P1", counts),
        *_section(
            "Known exploited (CISA KEV)" + (SHOWN_ONLY if filtered else ""), exploited
        ),
        *_section(
            "Remote access already approved in that time",
            _per_asset(
                assets,
                "access_overlapping",
                "not asked: no time was given",
                lambda i: [line(i, _access(i))],
            ),
        ),
        *_section("Earlier requests of this supplier", _earlier_requests(a)),
        *_section(
            "Earlier documents on these CVEs",
            _per_asset(
                assets,
                "documents_on_cves",
                "not asked: no CVE id was given",
                _short_document,
            ),
        ),
    ]


def _name(x: Answer, is_server: bool) -> str:
    return inert(x["asset"]) + (", the remote access server" if is_server else "")


def _counted(counts: Answer, what: str, where: str) -> str:
    """ "10 open P1 on ra-gw-01 (10 unconfirmed), first: CVE-… [source row, tier]" """
    text = f"- {counts['count']} {what} on {where}"
    if counts["count"]:
        text += f" ({counts['unconfirmed']} unconfirmed)"
    if first := counts.get("first"):
        text += f", first: {first['subject']['key']} {ref(first)}"
    return text


def _p1_count(x: Answer, is_server: bool, filtered: bool) -> str:
    return _counted(
        x["open_p1"], "open P1" + (SHOWN_ONLY if filtered else ""), _name(x, is_server)
    )


def _exploited_count(x: Answer, is_server: bool) -> str:
    counts = x["known_exploited"]
    text = _counted(counts, "open known exploited findings", _name(x, is_server))
    if unclear := counts["kev_not_known_or_hidden"]:
        text += f"; KEV date not known or hidden for {unclear} open findings"
    return text


def _exploited(x: Answer, is_server: bool) -> list[str]:
    """Two references: the KEV date and the assessment. Below it the reason, which has its own tier."""
    out = [_exploited_count(x, is_server)]
    for i in x["known_exploited"]["list"]:
        p = i["properties"]
        kev = f"in CISA KEV since {p['value']['kev_added']} {ref(p)}"
        out.append(line(i, f"{kev}: {_assessment(i)}", "  "))
        out += [f"  {text}" for text in _why(i, pointer=False)]
    return out


def _per_asset(
    assets: list[Answer],
    name: str,
    not_asked: str,
    lines: Callable[[Answer], list[str]],
) -> list[str]:
    if any(x[name] is None for x in assets):
        return [not_asked]
    out = []
    for x in assets:
        found = x[name]
        out.append(f"- {inert(x['asset'])}: " + ("" if found else "none"))
        out[-1] = out[-1].rstrip()
        out += [f"  {text}" for i in found[:OTHERS_SHOWN] for text in lines(i)]
        if (more := len(found) - OTHERS_SHOWN) > 0:
            out.append(f"  - and {more} more, not shown here")
    return out


def _short_document(d: Answer) -> list[str]:
    p, decided = d["properties"], d["decision"]
    about = f" (names {', '.join(d['cves'])})" if d.get("cves") else ""
    undecided = "" if decided else ", no decision yet"
    out = [line(p, _properties(p) + about + undecided)]
    return out + ([line(decided, _decided(decided), "  ")] if decided else [])


def _earlier_requests(a: Answer) -> list[str]:
    supplier = a["supplier"]
    if supplier is None:
        return ["not asked: no supplier was given"]
    if supplier["unmatched"]:
        return ["unmatched: this supplier is not in the memory's list"]
    head = f"{supplier['id']}: {_text(supplier, 'supplier_name')}"
    return [
        head,
        "",
        *_per_asset(a["assets"], "earlier_requests", "", _short_document),
    ]


def sentence(item: Answer) -> str:
    return SENTENCES[item["predicate"]](item)


ANSWERS: dict[str, Callable[[Answer, bool], list[str]]] = {
    "overview": _overview_answer,
    "asset": _asset_answer,
    "cve": _cve_answer,
    "supplier": _supplier_answer,
    "changes": _changes_answer,
    "briefing": _briefing_answer,
}


def _title(r: Answer) -> str:
    q = r["question"]
    if q["kind"] == "overview":
        return "# Overview"
    if q["kind"] == "changes":
        return f"# New since {_when(q['since'])}"
    if q["kind"] == "briefing":
        return f"# Briefing: {', '.join(inert(a) for a in q['assets'])}"
    title = f"# {q['kind'].upper() if q['kind'] == 'cve' else q['kind'].title()} {inert(q['id'])}"
    if r["found"] and q["kind"] == "supplier":
        title += f": {inert(r['answer']['untrusted_text']['supplier_name'] or q['id'])}"
        title += " (unmatched)" if q["id"].startswith("unmatched-") else ""
    return title


def render(r: Answer) -> str:
    q, hidden = r["question"], r["hidden"]
    synced = {
        s: _when(v["last_success"]) if v["last_success"] else "never"
        for s, v in r["synced"].items()
    }
    out = ["Last successful sync: " + ", ".join(f"{s} {t}" for s, t in synced.items())]
    if old := [s for s, v in r["synced"].items() if v["old"]]:
        out.append(
            f"**Old data:** no successful sync in the last 26 hours for {', '.join(old)}"
        )
    out += ["", _title(r), ""]
    if q["as_of"]:
        out.append(f"As known at {_when(q['as_of'])}.")
    if q["kind"] == "briefing":
        out += [*_asked(q), *(f"- {inert(a)}: {NOT_FOUND}" for a in r["not_found"])]
        if not r["found"]:
            return "\n".join(out) + "\n"
    if not r["found"]:
        return "\n".join([*out, NOT_FOUND]) + "\n"
    filtered = len(q["tiers"]) < len(TIERS)
    if filtered:
        text = f"Only {' and '.join(q['tiers'])} facts. Hidden: {hidden['facts']}"
        if hidden["depending"]:
            text += f", and {hidden['depending']} more that depend on a hidden one"
        out.append(text + ".")
    lines = ANSWERS[q["kind"]](r["answer"], filtered)
    if out[-1] == "":
        lines = lines[1:]
    return "\n".join([*out, *lines]) + "\n"


def as_json(r: Answer) -> str:
    """The same text on the command line and from the tool. A briefing is for programs, which get an error
    above a size limit, so it has no indentation."""
    if r["question"]["kind"] == "briefing":
        return json.dumps(r, separators=(",", ":")) + "\n"
    return json.dumps(r, indent=2) + "\n"


def _asked(q: Answer) -> list[str]:
    parts = [f"supplier {inert(q['supplier'])}"] if q["supplier"] else []
    parts += [", ".join(q["cves"])] if q["cves"] else []
    parts += [f"{_when(q['from'])} to {_when(q['to'])}"] if q["from"] else []
    return [f"Asked about: {'; '.join(parts)}."] if parts else []


# ---------------------------------------------------------------- command line


def _time(value: str) -> datetime:
    try:
        return times.with_zone(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _tiers(value: str) -> tuple[str, ...]:
    asked = {t.strip().lower() for t in value.split(",")}
    if not asked <= set(TIERS):
        raise argparse.ArgumentTypeError(
            f"use one or more of {','.join(TIERS)}, separated by commas"
        )
    return tuple(t for t in TIERS if t in asked)


def _parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help="JSON with everything")
    common.add_argument(
        "--as-of",
        type=_time,
        metavar="TIME",
        help="what was known at that time, e.g. 2026-12-22T13:00Z",
    )
    common.add_argument(
        "--tier",
        type=_tiers,
        default=TIERS,
        metavar="LIST",
        help="only these trust tiers, e.g. source,approved",
    )
    parser = argparse.ArgumentParser(
        prog="python -m hive.ask", description="Ask the shared memory. Read-only."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("overview", parents=[common], help="where to start")
    for name, what in (
        ("asset", "asset id"),
        ("cve", "CVE id"),
        ("supplier", "supplier id or name"),
    ):
        sub = commands.add_parser(name, parents=[common], help=f"by {what}")
        sub.add_argument("id", nargs="+" if name == "supplier" else None, help=what)
    sub = commands.add_parser("changes", parents=[common], help="new facts")
    sub.add_argument("--since", type=_time, required=True, metavar="TIME")
    sub = commands.add_parser(
        "briefing", parents=[common], help="the facts for one decision, without advice"
    )
    for name, dest, what in (
        ("--asset", "assets", "asset id"),
        ("--cve", "cves", "CVE id"),
    ):
        sub.add_argument(
            name,
            dest=dest,
            action="append",
            default=[],
            metavar="ID",
            help=f"{what}; may be repeated, at most {MAX_ASKED}",
        )
    sub.add_argument("--supplier", metavar="ID_OR_NAME", help="supplier id or name")
    for name, dest in (("--from", "start"), ("--to", "end")):
        sub.add_argument(name, dest=dest, type=_time, metavar="TIME")
    return parser


def _checked(argv: list[str] | None) -> argparse.Namespace:
    """The arguments. A wrong one ends the program with exit code 2."""
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "briefing":
        try:
            args.asked = Briefing.create(
                args.assets, args.supplier, args.cves, args.start, args.end
            )
        except ValueError as exc:
            parser.error(str(exc))
    return args


def answer(
    args: argparse.Namespace, memory: Memory, suppliers: Suppliers, now: datetime
) -> Answer:
    asker = Asker(memory, suppliers, now, args.as_of, args.tier)
    if args.command == "overview":
        return asker.overview()
    if args.command == "changes":
        return asker.changes(args.since)
    if args.command == "briefing":
        return asker.briefing(args.asked)
    if args.command == "supplier":
        return asker.supplier(" ".join(args.id))
    return asker.asset(args.id) if args.command == "asset" else asker.cve(args.id)


def main(
    argv: list[str] | None = None,
    memory: Memory | None = None,
    suppliers: Suppliers | None = None,
    now: datetime | None = None,
    out: TextIO | None = None,
) -> int:
    """`memory`, `suppliers` and `now` are given by the sample and the tests."""
    args = _checked(argv)
    suppliers = suppliers or Suppliers.from_env()
    now = now or datetime.now(UTC)
    if memory is None:
        result = _from_database(args, suppliers, now)
    else:
        result = answer(args, memory, suppliers, now)
    text = as_json(result) if args.json else render(result)
    print(text, end="", file=out or sys.stdout)
    return 0 if result["found"] else EXIT_NOT_FOUND


def _from_database(args: Any, suppliers: Suppliers, now: datetime) -> Answer:
    import psycopg

    from hive.db import PostgresMemory, connect_reader

    try:
        with connect_reader() as conn:
            return answer(args, PostgresMemory(conn), suppliers, now)
    except psycopg.Error as exc:
        raise SystemExit(f"the memory did not answer: {type(exc).__name__}") from None


if __name__ == "__main__":
    sys.exit(main())
