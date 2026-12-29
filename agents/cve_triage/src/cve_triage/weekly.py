"""Weekly CVE digest (Q-2.1-05, step 3): current state + the week's activity.

Three parts, all deterministic (no model call):

- **Risk acceptances to decide again** (PROJ-26): the open findings whose risk acceptance is no longer
  valid, has ended or ends within ENDS_SOON_DAYS days. `explain.acceptance_status` decides, on the
  decisions, analyses and events from before the end of the week (cve.finding_events, cve.analyses) and
  today's CVSS, KEV and inventory. Only shown when there is a case. It only reads.
- **Open now**: the current state at the end of the week, `cve.findings_as_of(week_end)` with
  status open (PROJ-7): every pair that is not retired, with its latest analysis, no age cutoff.
  "Open" means "still affected as far as the agent knows", not "assessed recently". Open
  findings whose latest analysis is older than WEEKLY_OPEN_DAYS days (default 30) are counted
  as **stale**.
- **The week in numbers**: runs (ok/failed), CVEs read, new or changed analyses by route,
  model escalations, guard results, tokens and cost, P1 alerts delivered, pairs retired and
  reopened (cve.finding_events), deferred backlog trend (open deferred pairs, same definition).

Stored append-only in cve.weekly_digests (db/migrations/003_weekly_digests.sql), then sent to
Telegram when TRIAGE_NOTIFY is p1 or always (the scheduled weekly job sets always).

    python -m cve_triage.weekly          # or: ops/run-job.sh cve-digest-weekly --force
"""

from __future__ import annotations

import html
import json
import os
from collections import Counter, defaultdict
from datetime import UTC, date, datetime, timedelta
from typing import Any

from cve_triage.assess import BUNDLE
from cve_triage.decide import ACCEPTED
from cve_triage.digest import action, bundle_lines, estate_label, estate_name
from cve_triage.explain import (
    CHECKS,
    EXPIRED,
    INVALIDATED,
    VALID,
    acceptance_status,
    facts_now,
)
from cve_triage.matcher import SECTOR_OT, Inventory

PRIOS = ("P1", "P2", "P3", "P4")
TOP_P2 = 15
MAX_P1_ROWS = 50
ENDS_SOON_DAYS = 14  # a valid acceptance is listed from this many days before its end
ENDS_SOON = "ends_soon"
ACCEPTANCE_STATES = (INVALIDATED, EXPIRED, ENDS_SOON)  # most urgent first

# The one definition of current findings (db/migrations/005_finding_state.sql)
# guard_reasons (PROJ-9): digest.action() withholds an action the guard found a URL in
_OPEN = """
SELECT f.cve_id, f.host_id, f.final_priority, f.rule_priority, f.guard_result, f.needs_review,
       f.recommended_action, f.created_at, f.route, f.cvss, f.kev, f.deferred,
       a.evidence->'guard_reasons' AS guard_reasons, a.evidence->>'patch_bundle' AS patch_bundle
  FROM cve.findings_as_of(%(as_of)s) f JOIN cve.analyses a ON a.id = f.analysis_id
 WHERE f.status = 'open'
"""


def _rows(cur, sql: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    cur.execute(sql, params)
    cols = [d.name for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def load(
    conn, week_end: datetime, days: int = 7, open_days: int = 30
) -> dict[str, Any]:
    """Everything the digest needs, read with plain SELECTs (works as cve_agent).

    `open_days` (WEEKLY_OPEN_DAYS) is the stale threshold, not a cutoff: every open finding is
    listed; those whose latest analysis is older than that are counted as stale."""
    start, end = week_end - timedelta(days=days), week_end
    p = {"s": start, "e": end}
    with conn.cursor() as cur:
        runs = _rows(
            cur,
            """
            SELECT status, count(*) AS n, coalesce(sum(cves_fetched), 0)::bigint AS fetched,
                   sum(cost_usd)::float AS cost
              FROM cve.runs WHERE started_at >= %(s)s AND started_at < %(e)s GROUP BY status""",
            p,
        )
        activity = _rows(
            cur,
            """
            SELECT coalesce(evidence->>'route', 'llm') AS route, guard_result, rule_priority, final_priority,
                   count(*) AS n,
                   sum(coalesce((evidence->'tokens'->>'input')::bigint, 0))::bigint AS tin,
                   sum(coalesce((evidence->'tokens'->>'output')::bigint, 0))::bigint AS tout
              FROM cve.analyses WHERE created_at >= %(s)s AND created_at < %(e)s
             GROUP BY 1, 2, 3, 4""",
            p,
        )
        cur.execute(
            "SELECT count(*) FROM cve.digests WHERE delivered_at >= %(s)s AND delivered_at < %(e)s",
            p,
        )
        alerts = cur.fetchone()[0]
        open_rows = _rows(cur, _OPEN, {"as_of": end})
        cur.execute(
            f"SELECT count(*) FROM ({_OPEN}) o WHERE deferred", {"as_of": start}
        )
        backlog_start = cur.fetchone()[0]
        events = _rows(
            cur,
            """
            SELECT event, count(*) AS n FROM cve.finding_events
             WHERE created_at >= %(s)s AND created_at < %(e)s
               AND event IN ('retired', 'reopened')   -- decision events are not counted
             GROUP BY event""",
            p,
        )

    return {
        "week_start": start,
        "week_end": end,
        "open_days": open_days,
        "runs": {r["status"]: r for r in runs},
        "activity": activity,
        "alerts_delivered": alerts,
        "open": open_rows,
        "events": {r["event"]: r["n"] for r in events},
        "backlog": {
            "start": backlog_start,
            "end": sum(1 for r in open_rows if r["deferred"]),
        },
    }


def acceptance_case(
    row: dict[str, Any], decision: dict[str, Any], facts: dict[str, Any], today: date
) -> dict[str, Any] | None:
    """The digest's case for one open finding and its acceptance, or None if nobody has to decide
    again yet. Holds no name and no free text of the decision: the digest goes to Telegram."""
    status, checks = acceptance_status(decision, facts, today)
    days = (decision["valid_until"] - today).days
    if status == VALID and days <= ENDS_SOON_DAYS:
        status = ENDS_SOON
    if status not in ACCEPTANCE_STATES:
        return None
    return {
        "cve_id": row["cve_id"],
        "host_id": row["host_id"],
        "final_priority": row["final_priority"],
        "state": status,
        "valid_until": decision["valid_until"],
        "days": days,  # until the end date, negative once it has passed
        "changes": [
            CHECKS[c["name"]][1]
            for c in checks
            if not c["passed"] and c["name"] != "expiry"
        ],
        "synthetic": bool((decision["rationale"] or {}).get("synthetic")),
    }


def acceptances(conn, d: dict[str, Any], inventory: Inventory) -> list[dict[str, Any]]:
    """The risk acceptances of the open findings in `d` (from `load`) that need a new decision, as of
    `week_end`. The latest decision per pair is read here because cve.current_decisions knows no date;
    the filter is the same (an approval never counts)."""
    open_rows = {(r["cve_id"], r["host_id"]): r for r in d["open"]}
    end = d["week_end"]
    with conn.cursor() as cur:
        latest = _rows(
            cur,
            """
            SELECT DISTINCT ON (cve_id, host_id)
                   id, cve_id, host_id, reason, rationale, valid_until, created_at
              FROM cve.finding_events
             WHERE event = 'decision' AND reason IN ('risk_accepted', 'acceptance_revoked')
               AND created_at < %(e)s
             ORDER BY cve_id, host_id, id DESC""",
            {"e": end},
        )
        accepted = {
            (e["cve_id"], e["host_id"]): e
            for e in latest
            if e["reason"] == ACCEPTED and (e["cve_id"], e["host_id"]) in open_rows
        }
        if not accepted:
            return []
        p = {
            "e": end,
            "cves": [cve_id for cve_id, _ in accepted],
            "hosts": [host_id for _, host_id in accepted],
        }
        history = """
             WHERE created_at < %(e)s
               AND (cve_id, host_id) IN (SELECT * FROM unnest(%(cves)s::text[], %(hosts)s::text[]))
             ORDER BY id"""
        analyses = _rows(
            cur,
            "SELECT id, cve_id, host_id, created_at, final_priority FROM cve.analyses"
            + history,
            p,
        )
        events = _rows(
            cur,
            "SELECT id, cve_id, host_id, created_at, event FROM cve.finding_events"
            + history,
            p,
        )
    hist: dict[tuple[str, str], dict[str, list[dict[str, Any]]]] = {
        pair: {"analyses": [], "events": []} for pair in accepted
    }
    for kind, rows in (("analyses", analyses), ("events", events)):
        for r in rows:
            hist[r["cve_id"], r["host_id"]][kind].append(r)
    today = end.astimezone(UTC).date()
    cases = (
        acceptance_case(
            open_rows[pair],
            decision,
            facts_now(open_rows[pair], inventory, *pair, hist[pair]),
            today,
        )
        for pair, decision in accepted.items()
    )
    return [c for c in cases if c is not None]


def is_stale(d: dict[str, Any], r: dict[str, Any]) -> bool:
    """Open, but the latest analysis is older than WEEKLY_OPEN_DAYS days."""
    return r["created_at"] < d["week_end"] - timedelta(days=d["open_days"])


def stats(d: dict[str, Any]) -> dict[str, Any]:
    """Aggregates shared by the markdown, the Telegram caption and cve.weekly_digests.stats."""
    act = d["activity"]
    route: Counter[str] = Counter()
    guard: Counter[str] = Counter()
    raised = lowered = tin = tout = 0
    for r in act:
        route[r["route"]] += r["n"]
        guard[r["guard_result"]] += r["n"]
        if r["route"] == "llm" and r["guard_result"] != "rejected":
            if r["final_priority"] < r["rule_priority"]:
                raised += r["n"]
            elif r["final_priority"] > r["rule_priority"]:
                lowered += r["n"]
        tin += r["tin"] or 0
        tout += r["tout"] or 0
    runs = d["runs"]
    costs = [r["cost"] for r in runs.values() if r.get("cost") is not None]
    open_by = Counter(r["final_priority"] for r in d["open"] if not r["deferred"])
    # only when there is one, so the stats of an estate without bundles stay as they were (PROJ-11)
    bundled = {"bundle": route[BUNDLE]} if route[BUNDLE] else {}
    cases = Counter(c["state"] for c in d.get("acceptances") or [])
    # the same: only when there is a case (PROJ-26)
    accepted = {"acceptances": {s: cases[s] for s in ACCEPTANCE_STATES}}
    return {
        "runs_ok": runs.get("ok", {}).get("n", 0),
        "runs_failed": runs.get("failed", {}).get("n", 0),
        "runs_running": runs.get("running", {}).get("n", 0),
        "cves_fetched": sum(int(r["fetched"]) for r in runs.values()),
        "analyses": sum(route.values()),
        "model": route.get("llm", 0),
        "rule_only": route.get("rule-only", 0),
        "deferred": route.get("cap", 0),
        **bundled,
        "raised": raised,
        "lowered": lowered,
        "guard": {k: guard.get(k, 0) for k in ("passed", "corrected", "rejected")},
        "tokens_in": tin,
        "tokens_out": tout,
        "cost_usd": round(sum(costs), 4) if costs else None,
        "alerts_delivered": d["alerts_delivered"],
        "open": {p: open_by.get(p, 0) for p in PRIOS},
        "open_deferred": sum(1 for r in d["open"] if r["deferred"]),
        "open_needs_review": sum(
            1 for r in d["open"] if r["needs_review"] and not r["deferred"]
        ),
        "open_stale": sum(1 for r in d["open"] if is_stale(d, r)),
        "retired": (d.get("events") or {}).get("retired", 0),
        "reopened": (d.get("events") or {}).get("reopened", 0),
        "backlog_start": d["backlog"]["start"],
        "backlog_end": d["backlog"]["end"],
        **(accepted if cases else {}),
    }


def _cell(s: Any, n: int = 140) -> str:
    s = " ".join(str(s or "").split()).replace("|", "/")
    return s if len(s) <= n else s[: n - 1] + "…"


def _ts(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%d %H:%M")


def _how(r: dict[str, Any]) -> str:
    if r["route"] != "llm":
        return "rule only"
    if r["guard_result"] == "passed" and r["final_priority"] != r["rule_priority"]:
        return f"model {r['rule_priority']}→{r['final_priority']}"
    return r["guard_result"]


def _days(n: int) -> str:
    return f"{n} day" if n == 1 else f"{n} days"


def _acceptance_state(c: dict[str, Any]) -> str:
    if c["state"] == INVALIDATED:
        return "no longer valid"
    if c["state"] == EXPIRED:
        return f"ended {_days(-c['days'])} ago"
    return f"ends in {_days(c['days'])}" if c["days"] else "ends today"


def acceptance_lines(cases: list[dict[str, Any]]) -> list[str]:
    """The section of the Markdown, every case in it; nothing without a case."""
    if not cases:
        return []
    lines = [
        f"## Risk acceptances to decide again · {len(cases)}",
        "",
        "| Host | CVE | Priority now | State | Valid until | What changed |",
        "|---|---|---|---|---|---|",
    ]
    for c in sorted(
        cases,
        key=lambda c: (
            ACCEPTANCE_STATES.index(c["state"]),
            c["valid_until"],
            c["host_id"],
            c["cve_id"],
        ),
    ):
        changed = ", ".join(c["changes"]) or "–"
        demo = " (synthetic demo decision)" if c["synthetic"] else ""
        lines.append(
            f"| {c['host_id']} | [{c['cve_id']}](https://nvd.nist.gov/vuln/detail/{c['cve_id']}) | "
            f"{c['final_priority']} | {_acceptance_state(c)} | {c['valid_until'].isoformat()} | "
            f"{changed}{demo} |"
        )
    return [
        *lines,
        "",
        (
            "Renew with cve-decide accept, or end it with cve-decide revoke; "
            "see docs/cve-triage/decisions.md. Listed every week until then."
        ),
        "",
    ]


def acceptance_caption(counts: dict[str, int] | None) -> list[str]:
    """The caption line with the counts of `stats`, only the parts that are not zero."""
    if not counts:
        return []
    soon = counts[ENDS_SOON]
    parts = [
        (counts[INVALIDATED], "no longer valid"),
        (counts[EXPIRED], "ended"),
        (soon, "ends soon" if soon == 1 else "end soon"),
    ]
    return ["Risk acceptances: " + " · ".join(f"{n} {t}" for n, t in parts if n)]


def render(d: dict[str, Any], inventory: Inventory | None = None) -> str:
    """`inventory`: names the estate and gives the patch windows of the bundle section."""
    st = stats(d)
    assessed = sorted(
        (r for r in d["open"] if not r["deferred"]),
        key=lambda r: (-(r["cvss"] or 0), r["host_id"], r["cve_id"]),
    )
    by_prio: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in assessed:
        by_prio[r["final_priority"]].append(r)

    o = st["open"]
    lines = [
        "# CVE triage · weekly digest",
        "",
        f"Week {_ts(d['week_start'])} → {_ts(d['week_end'])} UTC · {estate_label(inventory)}",
        "",
        *acceptance_lines(d.get("acceptances") or []),
        "## Open now · current findings (latest assessment per CVE × host, not retired)",
        "",
        (
            "| P1 | P2 | P3 | P4 | Deferred (rule floor only) | Needs review "
            f"| Stale (latest assessment > {d['open_days']} days) |"
        ),
        "|---|---|---|---|---|---|---|",
        (
            f"| {o['P1']} | {o['P2']} | {o['P3']} | {o['P4']} | {st['open_deferred']} "
            f"| {st['open_needs_review']} | {st['open_stale']} |"
        ),
    ]

    p1 = by_prio.get("P1", [])
    lines += ["", f"### P1 · {len(p1)}"]
    if p1:
        lines += [
            "",
            "| Host | CVE | CVSS | | Assessed | How | Action |",
            "|---|---|---|---|---|---|---|",
        ]
        for r in p1[:MAX_P1_ROWS]:
            lines.append(
                f"| {r['host_id']} | [{r['cve_id']}](https://nvd.nist.gov/vuln/detail/{r['cve_id']}) | "
                f"{r['cvss'] if r['cvss'] is not None else '–'} | {'KEV' if r['kev'] else ''} | "
                f"{r['created_at'].astimezone(UTC):%m-%d} | {_how(r)} | {_cell(action(r))} |"
            )
        if len(p1) > MAX_P1_ROWS:
            lines.append(
                f"\n… {len(p1) - MAX_P1_ROWS} more P1 rows (see cve.analyses)."
            )
    else:
        lines.append("None.")

    # bundled rows count in the totals above, but only the bundle section lists them
    p2 = [r for r in by_prio.get("P2", []) if r["route"] != BUNDLE]
    lines += ["", f"### P2 · {len(p2)}"]
    if p2:
        top = [r for r in p2 if r["route"] == "llm"][:TOP_P2]
        if top:
            lines += [
                "",
                f"Top {len(top)} model-assessed by CVSS:",
                "",
                "| Host | CVE | CVSS | | How | Action |",
                "|---|---|---|---|---|---|",
            ]
            for r in top:
                lines.append(
                    f"| {r['host_id']} | [{r['cve_id']}](https://nvd.nist.gov/vuln/detail/{r['cve_id']}) | "
                    f"{r['cvss'] if r['cvss'] is not None else '–'} | {'KEV' if r['kev'] else ''} | "
                    f"{_how(r)} | {_cell(action(r))} |"
                )
        per_host = Counter(r["host_id"] for r in p2)
        lines += [
            "",
            "Per host: " + " · ".join(f"{h} {n}" for h, n in sorted(per_host.items())),
        ]
    else:
        lines.append("None.")

    bundled = [r for r in assessed if r["route"] == BUNDLE]
    if bundled:
        lines += ["", "### Patch bundles", "", *bundle_lines(bundled, inventory)]

    hosts = sorted({r["host_id"] for r in d["open"]})
    if hosts:
        lines += [
            "",
            "### Per host",
            "",
            "| Host | P1 | P2 | P3 | P4 | Deferred |",
            "|---|---|---|---|---|---|",
        ]
        for h in hosts:
            c = Counter(r["final_priority"] for r in assessed if r["host_id"] == h)
            dfr = sum(1 for r in d["open"] if r["host_id"] == h and r["deferred"])
            lines.append(
                f"| {h} | "
                + " | ".join(str(c.get(p, 0)) for p in PRIOS)
                + f" | {dfr} |"
            )

    g = st["guard"]
    delta = st["backlog_end"] - st["backlog_start"]
    cost = f" · ${st['cost_usd']:.4f}" if st["cost_usd"] is not None else ""
    lines += [
        "",
        "## The week in numbers",
        "",
        "| | |",
        "|---|---|",
        f"| Runs ok / failed | {st['runs_ok']} / {st['runs_failed']}"
        + (f" (still running: {st['runs_running']})" if st["runs_running"] else "")
        + " |",
        f"| CVEs read from NVD | {st['cves_fetched']:,} |",
        (
            f"| New or changed analyses | {st['analyses']} · model {st['model']} / rule only {st['rule_only']}"
            f" / deferred {st['deferred']}"
            + (f" / patch bundle {st['bundle']}" if st.get("bundle") else "")
            + " |"
        ),
        f"| Model changed the rule priority | raised {st['raised']} · lowered {st['lowered']} |",
        f"| Guard passed / corrected / rejected | {g['passed']} / {g['corrected']} / {g['rejected']} |",
        f"| Model usage | {st['tokens_in']:,} in / {st['tokens_out']:,} out tokens{cost} |",
        f"| P1 alerts delivered | {st['alerts_delivered']} |",
        f"| Pairs retired / reopened (current state) | {st['retired']} / {st['reopened']} |",
        (
            f"| Deferred backlog (pairs waiting for the model) | {st['backlog_start']} → {st['backlog_end']}"
            f" ({delta:+d}) |"
        ),
    ]
    lines += [
        "",
        "_Deterministic summary of cve.analyses, cve.finding_events and cve.runs; no model call._",
    ]
    return "\n".join(lines) + "\n"


def caption(d: dict[str, Any], inventory: Inventory | None = None) -> str:
    """Short HTML for the Telegram message that carries the markdown file. An OT estate is named."""
    st = stats(d)
    e = lambda v: html.escape(str(v), quote=False)
    o = st["open"]
    cost = f" · ${st['cost_usd']:.2f}" if st["cost_usd"] is not None else ""
    head = "📋" if not st["runs_failed"] else "⚠️"
    ot = inventory is not None and inventory.sector == SECTOR_OT
    name = estate_name(inventory) if ot else None
    lines = [
        f"{head} <b>CVE triage{f' · {e(name)}' if name else ''} · weekly digest</b>",
        f"{e(_ts(d['week_start']))} → {e(_ts(d['week_end']))} UTC",
        "",
        f"<b>Open now:</b> P1 {o['P1']} · P2 {o['P2']} · P3 {o['P3']} · P4 {o['P4']}",
        f"Deferred {st['open_deferred']} · needs review {st['open_needs_review']} · stale {st['open_stale']}",
        *acceptance_caption(st.get("acceptances")),
        "",
        f"<b>Week:</b> runs {st['runs_ok']} ok / {st['runs_failed']} failed · {st['cves_fetched']:,} CVEs read",
        f"Analyses {st['analyses']} (model {st['model']}, raised {st['raised']}){cost}",
        f"P1 alerts sent {st['alerts_delivered']} · backlog {st['backlog_start']} → {st['backlog_end']}",
        f"Retired {st['retired']} · reopened {st['reopened']}",
    ]
    return "\n".join(lines)


def save(conn, d: dict[str, Any], markdown: str) -> int:
    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "INSERT INTO cve.weekly_digests (week_start, week_end, markdown, stats) "
            "VALUES (%s, %s, %s, %s) RETURNING id",
            (d["week_start"], d["week_end"], markdown, json.dumps(stats(d))),
        )
        return cur.fetchone()[0]


def mark_delivered(conn, digest_id: int) -> None:
    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE cve.weekly_digests SET delivered_at = now() WHERE id = %s AND delivered_at IS NULL",
            (digest_id,),
        )


def deliver(
    d: dict[str, Any],
    markdown: str,
    digest_id: int,
    notifier,
    mark=None,
    outbox=None,
    marks=None,
    inventory: Inventory | None = None,
) -> dict[str, Any]:
    """Store the weekly digest in the outbox, resend anything older still pending, then send it
    (Q-2.1-09). A failed send stays pending for the next run or `python -m cve_triage.notify --retry`."""
    from cve_triage import notify

    outbox = outbox if outbox is not None else notify.MemoryOutbox()
    marks = {**(marks or {}), "weekly": mark}
    retried = notify.retry(outbox, notifier, marks) if outbox.pending() else None
    nid = outbox.add(
        "weekly",
        [digest_id],
        caption(d, inventory),
        f"cve-weekly-{d['week_end'].astimezone(UTC):%Y-%m-%d}.md",
        markdown,
    )
    error = notify._flush(outbox, notifier, marks, only=nid)[1][nid]
    res: dict[str, Any] = (
        {"sent": True}
        if error is None
        else {"sent": False, "error": error, "notification_id": nid}
    )
    if retried:
        res["retried"] = retried
    return res


def main() -> None:
    import psycopg

    from cve_triage import notify
    from cve_triage.db import (
        require_agent_credentials,
        require_least_privilege,
    )
    from cve_triage.triage import DEFAULT_INVENTORY

    require_agent_credentials()
    mode = notify.mode_from_env()
    notifier = notify.TelegramNotifier.from_env() if mode != "off" else None
    if mode != "off" and notifier is None:
        raise SystemExit(
            "TRIAGE_NOTIFY is on but TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID are not set"
        )
    inventory = Inventory.load(os.getenv("CVE_INVENTORY") or DEFAULT_INVENTORY)
    days = int(os.getenv("WEEKLY_DAYS") or 7)
    open_days = int(
        os.getenv("WEEKLY_OPEN_DAYS") or 30
    )  # stale threshold, not a cutoff
    end = (
        datetime.fromisoformat(os.environ["WEEKLY_END"])
        if os.getenv("WEEKLY_END")
        else datetime.now(UTC)
    )
    with psycopg.connect(os.getenv("DATABASE_URL", ""), autocommit=True) as conn:
        require_least_privilege(conn)
        d = load(conn, end, days, open_days)
        d["acceptances"] = acceptances(conn, d, inventory)
        md = render(d, inventory)
        digest_id = save(conn, d, md)
        if notifier:
            delivery = deliver(
                d,
                md,
                digest_id,
                notifier,
                lambda i: mark_delivered(conn, i),
                outbox=notify.PostgresOutbox(conn),
                marks=notify.delivered_marks(conn),
                inventory=inventory,
            )
        else:
            delivery = {"sent": False, "reason": "TRIAGE_NOTIFY=off"}
    print(
        json.dumps(
            {"weekly_digest_id": digest_id, "stats": stats(d), "delivery": delivery},
            indent=2,
            default=str,
        )
    )
    if os.getenv("TRIAGE_PRINT_DIGEST", "true").lower() not in ("false", "0", "off"):
        print("\n" + "-" * 72 + "\n" + md)
    if delivery.get("error"):
        raise SystemExit(3)


if __name__ == "__main__":
    main()
