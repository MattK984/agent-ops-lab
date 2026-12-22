"""Markdown digest of one triage run (deterministic template, no LLM).

P1 and P2 are listed in full; P3 and P4 as counts per host plus the top rows, so a
kernel-heavy week stays readable. Stored in cve.digests; delivery is Q-2.1-05.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from cve_triage.assess import BUNDLE
from cve_triage.matcher import Inventory
from cve_triage.priority import URL_REASON

DETAIL = ("P1", "P2")
TOP_LOW = 5


BASELINE_NOTE = "Baseline scan: all known CVEs of the inventory's products"


def estate_name(inventory: Inventory | None) -> str | None:
    """The organisation of the inventory without its trailing " (synthetic)"."""
    name = ((inventory.organisation if inventory else None) or "").strip()
    return name.removesuffix(" (synthetic)") or None


def estate_label(inventory: Inventory | None) -> str:
    name = estate_name(inventory)
    return f"{name} (synthetic estate)" if name else "synthetic estate"


def bundle_lines(rows: list[dict[str, Any]], inventory: Inventory | None) -> list[str]:
    """One line per host and patch bundle: the change to plan, not its flaws (PROJ-11). `rows` are
    the bundled rows (host_id, final_priority, patch_bundle); the window is the inventory's."""
    windows = {
        h.id: h.meta.get("patch_window") for h in (inventory.hosts if inventory else [])
    }
    groups: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    for r in rows:
        groups[(r["host_id"], r.get("patch_bundle") or "patch bundle")][
            r["final_priority"]
        ] += 1
    out = []
    for (host, bundle), prios in sorted(groups.items()):
        n = prios.total()
        window = " ".join(str(windows.get(host) or "").split())
        out.append(
            f"- {host} · {bundle}: {n} CVE{'' if n == 1 else 's'} in one change ("
            + " · ".join(f"{p} {c}" for p, c in sorted(prios.items()))
            + ")"
            + (f" · window: {window}" if window else "")
        )
    return out


def _kev(a: dict[str, Any]) -> str:
    return "KEV" if a.get("kev") else ""


def _guard(a: dict[str, Any]) -> str:
    g = a["guard_result"]
    if a["route"] != "llm":
        return "rule-only" + (" (over cap)" if a["route"] == "cap" else "")
    if g == "passed" and a["final_priority"] != a["rule_priority"]:
        return f"model {a['rule_priority']}→{a['final_priority']}"
    return g


WITHHELD = "action withheld: contains a URL (needs review)"


def guard_reasons(a: dict[str, Any]) -> list[str]:
    """The guard reasons of a row: from its evidence (analysis rows) or a `guard_reasons` field
    (weekly rows read them next to the current state)."""
    ev = a.get("evidence") or {}
    return list(ev.get("guard_reasons") or a.get("guard_reasons") or [])


def action(a: dict[str, Any]) -> str:
    """What operator output shows as the action. A guard-rejected model answer is never shown
    (Q-2.1-08), also for rows stored before the fix that still carry it in the column. An action the
    guard found a URL in (PROJ-9) is withheld; rows written before that check render as before."""
    if a.get("guard_result") == "rejected":
        return f"model output rejected · rule floor {a.get('rule_priority') or a.get('final_priority')}"
    if URL_REASON in guard_reasons(a):
        return WITHHELD
    return a.get("recommended_action") or ""


def _cell(s: Any, n: int = 160) -> str:
    s = " ".join(str(s or "").split()).replace("|", "/")
    return s if len(s) <= n else s[: n - 1] + "…"


def _view(a: dict[str, Any]) -> dict[str, Any]:
    ev = a.get("evidence") or {}
    return {
        **a,
        "route": ev.get("route", "llm"),
        "cvss": ev.get("cvss"),
        "kev": ev.get("kev"),
        "patch_bundle": ev.get("patch_bundle"),
        "guard_reason": "; ".join(ev.get("guard_reasons") or []),
    }


def reconcile_line(rc: dict[str, Any] | None) -> str | None:
    """One table row with the reconcile counts (PROJ-7), only when one of them is non-zero."""
    if not rc:
        return None
    retired = rc.get("retired") or {}
    total = sum(retired.values())
    kev_restored = rc.get("kev_restored", 0)
    if not (total or rc.get("reopened") or rc.get("host_changed") or kev_restored):
        return None
    return (
        f"| Current state (reconcile, {rc.get('checked', 0)} pairs checked) | retired {total}"
        f" (host removed {retired.get('host_removed', 0)} · not affected {retired.get('not_affected', 0)}"
        f" · needs review {retired.get('needs_review', 0)}) · reopened {rc.get('reopened', 0)}"
        f" · host facts changed {rc.get('host_changed', 0)}"
        + (f" · KEV back to P1: {kev_restored}" if kev_restored else "")
        + " |"
    )


def render(
    summary: dict[str, Any],
    analyses: list[dict[str, Any]],
    inventory: Inventory | None = None,
) -> str:
    """`inventory`: names the estate and gives the patch windows of the bundle section."""
    s = summary
    analyses = [_view(a) for a in analyses]
    a_stats = s.get("assessment", {})
    guard = Counter(a["guard_result"] for a in analyses)
    by_prio: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for a in analyses:
        by_prio[a["final_priority"]].append(a)
    for rows in by_prio.values():
        rows.sort(key=lambda a: (-(a.get("cvss") or 0), a["host_id"], a["cve_id"]))
    # bundled rows count in the priority totals, but only the bundle section lists them
    bundled = [a for a in analyses if a["route"] == BUNDLE]

    if s.get("pass") == "deferred":
        b = s.get("backlog", {})
        head = [
            f"# CVE triage digest · run {s['run_id']} · backlog pass",
            "",
            (
                f"Deferred pairs worked: {b.get('picked', 0)} of {b.get('before', 0)} (KEV, then CVSS, then oldest)"
                + (
                    f" · retired on the way (no longer affected): {b['retired']}"
                    if b.get("retired")
                    else ""
                )
                + f" · no NVD fetch · {estate_label(inventory)}"
            ),
            "",
        ]
    else:
        head = [
            f"# CVE triage digest · run {s['run_id']}",
            "",
            f"Window {s['window_start'][:16]} → {s['window_end'][:16]} UTC · {estate_label(inventory)}",
            "",
        ]
        if s.get("baseline"):
            head += [BASELINE_NOTE, ""]
    lines = [
        *head,
        "| | |",
        "|---|---|",
        f"| CVEs read from NVD | {s.get('fetched', 0)} |",
        (
            f"| Affected (CVE × host) | {a_stats.get('affected_pairs', 0)} · new or changed: "
            f"{len(analyses)} · unchanged, already assessed: {a_stats.get('unchanged', 0)} |"
        ),
        (
            f"| Assessed by model / rule only / over cap{' / patch bundle' if bundled else ''} | "
            f"{a_stats.get('llm', 0)} / {a_stats.get('rule-only', 0)} / {a_stats.get('cap', 0)}"
            + (f" / {len(bundled)}" if bundled else "")
            + " |"
        ),
        (
            f"| Guard passed / corrected / rejected | {guard.get('passed', 0)} / {guard.get('corrected', 0)}"
            f" / {guard.get('rejected', 0)} |"
        ),
        "| Priorities P1 / P2 / P3 / P4 | "
        + " / ".join(str(len(by_prio.get(p, []))) for p in ("P1", "P2", "P3", "P4"))
        + " |",
    ]
    usage = s.get("usage", {})
    if usage.get("input_tokens"):
        cost = usage.get("cost_usd")
        lines.append(
            f"| Model usage | {usage['input_tokens']:,} in / {usage['output_tokens']:,} out tokens"
            + (f" · ${cost:.4f}" if cost is not None else "")
            + " |"
        )
    rc = reconcile_line(s.get("reconcile"))
    if rc:
        lines.append(rc)
    nr = s.get("needs_review", {})
    if nr.get("rows"):
        lines.append(
            f"| Waiting for NVD analysis (not assessed) | {nr['rows']} rows, {nr['cves']} CVEs |"
        )

    if not analyses:
        lines += ["", "Nothing new or changed in this window."]
        return "\n".join(lines) + "\n"

    for p in DETAIL:
        rows = [a for a in by_prio.get(p, []) if a["route"] != BUNDLE]
        lines += ["", f"## {p} · {len(rows)}"]
        if not rows:
            lines.append("None.")
            continue
        assessed = [a for a in rows if a["route"] == "llm"]
        floor_only = [a for a in rows if a["route"] != "llm"]
        if assessed:
            lines += [
                "",
                "| Host | CVE | CVSS | | Action | Check |",
                "|---|---|---|---|---|---|",
            ]
        if floor_only:
            counts = Counter((a["host_id"], a["route"]) for a in floor_only)
            label = {"cap": "deferred over cap", "rule-only": "rule only"}
            note = " · ".join(
                f"{h} {label.get(r, r)}: {n}" for (h, r), n in sorted(counts.items())
            )
            kev = [a["cve_id"] for a in floor_only if a.get("kev")]
            lines_after = [
                "",
                f"Rule priority only, no model assessment ({len(floor_only)}): {note}"
                + (f" · KEV among them: {', '.join(kev)}" if kev else ""),
            ]
        else:
            lines_after = []
        for a in assessed:
            lines.append(
                f"| {a['host_id']} | [{a['cve_id']}](https://nvd.nist.gov/vuln/detail/{a['cve_id']}) | "
                f"{a.get('cvss') if a.get('cvss') is not None else '–'} | {_kev(a)} | "
                f"{_cell(action(a))} | {_guard(a)} |"
            )
        lines += lines_after

    if bundled:
        lines += ["", "## Patch bundles", "", *bundle_lines(bundled, inventory)]

    low = [a for p in ("P3", "P4") for a in by_prio.get(p, []) if a["route"] != BUNDLE]
    if low:
        per_host = Counter((a["host_id"], a["final_priority"]) for a in low)
        lines += ["", f"## P3 / P4 · {len(low)}", ""]
        lines.append(
            " · ".join(f"{h} {p}: {n}" for (h, p), n in sorted(per_host.items()))
        )
        lines += ["", f"Top {min(TOP_LOW, len(low))} by CVSS:", ""]
        for a in sorted(low, key=lambda a: -(a.get("cvss") or 0))[:TOP_LOW]:
            lines.append(
                f"- {a['final_priority']} {a['host_id']} {a['cve_id']} "
                f"(CVSS {a.get('cvss') if a.get('cvss') is not None else '–'}, {_guard(a)})"
            )

    flagged = [a for a in analyses if a["needs_review"]]
    if flagged:
        deferred = [a for a in flagged if a["route"] == "cap"]
        other = [a for a in flagged if a["route"] != "cap"]
        lines += ["", f"## Needs human review · {len(flagged)}", ""]
        for a in other[:20]:
            lines.append(
                f"- {a['host_id']} {a['cve_id']} {a['final_priority']}: {_cell(a.get('guard_reason'), 200)}"
            )
        if deferred:
            per_host = Counter(a["host_id"] for a in deferred)
            lines.append(
                f"- {len(deferred)} deferred over the model cap, assessed when they reappear: "
                + " · ".join(f"{h} {n}" for h, n in sorted(per_host.items()))
            )

    lines += [
        "",
        (
            f"_Trace: LangSmith run `{s.get('langsmith_run_id', '')}` · prompt {s.get('prompt_version', '')}"
            f" · model {s.get('model', '')}_"
        ),
    ]
    return "\n".join(lines) + "\n"
