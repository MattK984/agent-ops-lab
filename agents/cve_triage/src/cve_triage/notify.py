"""Digest delivery via Telegram (Q-2.1-05).

    TRIAGE_NOTIFY=off     no delivery (default; manual runs stay silent)
    TRIAGE_NOTIFY=p1      daily alert only when the run has new or changed P1s
    TRIAGE_NOTIFY=always  alert after every run (testing)

The alert is a short HTML message (P1 rows, run counts) plus the run's full markdown digest
as a .md attachment. Only TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are read. The token is part
of every Bot API URL, so errors are reported by type and API description only, never with the
request URL.

Delivery is recoverable (Q-2.1-09): every alert is stored in the outbox (cve.notifications)
before it is sent. Each run first resends whatever is still pending, from the stored text, so no
model call is repeated. After 2 failed attempts a notification is `failed` and the next alert
carries a warning line (on a quiet day in p1 mode that warning is sent on its own).

    python -m cve_triage.notify --test     # one test message to the configured chat
    python -m cve_triage.notify --retry    # resend pending notifications now (any TRIAGE_NOTIFY mode)
"""

from __future__ import annotations

import html
import os
import sys
from collections.abc import Callable
from typing import Any

import httpx

from cve_triage.outbox import MAX_ATTEMPTS, MemoryOutbox, Outbox, PostgresOutbox

API = "https://api.telegram.org"
MODES = ("off", "p1", "always")
MAX_TEXT = 4096  # Telegram message limit
MAX_CAPTION = 1024  # Telegram document caption limit
MAX_P1_ROWS = 10


class NotifyError(RuntimeError):
    """Delivery failed; the message never contains the bot token."""


def mode_from_env() -> str:
    mode = (os.getenv("TRIAGE_NOTIFY") or "off").strip().lower()
    if mode not in MODES:
        raise SystemExit(f"TRIAGE_NOTIFY must be one of {MODES}, not {mode!r}")
    return mode


class TelegramNotifier:
    def __init__(
        self,
        token: str,
        chat_id: str,
        client: httpx.Client | None = None,
        api: str = API,
    ):
        self._token = token
        self.chat_id = chat_id
        self._client = client or httpx.Client(timeout=20)
        self._api = api

    @classmethod
    def from_env(cls) -> TelegramNotifier | None:
        token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
        chat = (os.getenv("TELEGRAM_CHAT_ID") or "").strip()
        return cls(token, chat) if token and chat else None

    def _call(self, method: str, **kwargs: Any) -> dict[str, Any]:
        try:
            r = self._client.post(f"{self._api}/bot{self._token}/{method}", **kwargs)
            body = r.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise NotifyError(f"telegram {method}: {type(exc).__name__}") from None
        if not body.get("ok"):
            desc = str(body.get("description", f"HTTP {r.status_code}")).replace(
                self._token, "***"
            )
            raise NotifyError(f"telegram {method}: {desc}")
        return body["result"]

    def send_message(self, text: str) -> int:
        res = self._call(
            "sendMessage",
            data={
                "chat_id": self.chat_id,
                "text": text[:MAX_TEXT],
                "parse_mode": "HTML",
                "disable_web_page_preview": "true",
            },
        )
        return res["message_id"]

    def send_document(self, filename: str, content: bytes, caption: str = "") -> int:
        res = self._call(
            "sendDocument",
            data={
                "chat_id": self.chat_id,
                "caption": caption[:MAX_CAPTION],
                "parse_mode": "HTML",
            },
            files={"document": (filename, content, "text/markdown")},
        )
        return res["message_id"]


def _e(v: Any) -> str:
    return html.escape(str(v if v is not None else "–"), quote=False)


def daily_alert(summary: dict[str, Any]) -> str:
    """Short HTML alert for one run (P1 rows first, then counts)."""
    s = summary
    p1 = s.get("p1") or []
    a = s.get("assessment") or {}
    prio = s.get("final_priority") or {}
    # only an OT estate puts its name in the summary (PROJ-11)
    title = "CVE triage" + (f" · {_e(s['estate'])}" if s.get("estate") else "")
    head = (
        f"🔴 <b>{title} · {len(p1)} new P1</b>"
        if p1
        else f"🟢 <b>{title} · no new P1</b>"
    )
    lines = [
        head,
        (
            f"Run {_e(s.get('run_id'))} · {_e(str(s.get('window_start', ''))[:16])} → "
            f"{_e(str(s.get('window_end', ''))[:16])} UTC"
        ),
        "",
    ]
    for r in p1[:MAX_P1_ROWS]:
        tags = " · ".join(
            t
            for t in (
                "KEV" if r.get("kev") else "",
                "from backlog" if r.get("backlog") else "",
                f"model {r['rule_priority']}→P1"
                if r.get("route") == "llm" and r.get("rule_priority") != "P1"
                else "",
                "rule only" if r.get("route") != "llm" else "",
                # PROJ-9: a flagged P1 still alerts, marked as not yet verified
                "⚠ needs review" if r.get("needs_review") else "",
            )
            if t
        )
        lines.append(
            f"• <b>{_e(r['host_id'])}</b> "
            f'<a href="https://nvd.nist.gov/vuln/detail/{_e(r["cve_id"])}">{_e(r["cve_id"])}</a> '
            f"CVSS {_e(r.get('cvss'))}" + (f" · {_e(tags)}" if tags else "")
        )
        if r.get("rejected") or r.get("guard_result") == "rejected":
            # Q-2.1-08: never the rejected model text, only the rule floor
            lines.append(
                f"  ↳ model output rejected · rule floor {_e(r.get('rule_priority') or 'P1')}"
            )
        elif r.get("action"):
            act = " ".join(str(r["action"]).split())
            lines.append(f"  ↳ {_e(act[:160] + ('…' if len(act) > 160 else ''))}")
    if len(p1) > MAX_P1_ROWS:
        lines.append(f"… and {len(p1) - MAX_P1_ROWS} more in the attached digest")
    if p1:
        lines.append("")
    lines.append(
        f"Affected pairs {_e(a.get('affected_pairs', 0))} · new/changed "
        f"{_e(sum(prio.values()))} (P1 {_e(prio.get('P1', 0))} / P2 {_e(prio.get('P2', 0))} / "
        f"P3 {_e(prio.get('P3', 0))} / P4 {_e(prio.get('P4', 0))})"
    )
    g = s.get("guard") or {}
    guard = (
        " / ".join(str(g.get(k, 0)) for k in ("passed", "corrected", "rejected"))
        if g
        else "–"
    )
    lines.append(
        f"Model {_e(a.get('llm', 0))} · rule only {_e(a.get('rule-only', 0))} · "
        f"deferred {_e(a.get('cap', 0))} · "
        + (f"patch bundle {_e(a['bundle'])} · " if a.get("bundle") else "")
        + f"guard {_e(guard)}"
    )
    bp = s.get("backlog_pass")
    if bp:
        lines.append(
            f"Backlog pass: {_e(bp['assessed'])} assessed ({_e(bp['p1'])} P1) · "
            f"{_e(bp['left'])} still deferred"
        )
    cost = (s.get("usage") or {}).get("cost_usd")
    if cost is not None:
        lines.append(f"Cost ${cost:.4f}")
    lines += failure_lines(s.get("undelivered") or [])
    return "\n".join(lines)


def _what(n: dict[str, Any]) -> str:
    refs = ", ".join(str(r) for r in n["ref_ids"])
    names = {
        "daily": f"daily alert of run {refs}",
        "weekly": f"weekly digest #{refs}",
        "watch": f"watch report #{refs}",
    }
    return names[n["kind"]]


def delivered_marks(conn: Any) -> dict[str, Callable[[int], None] | None]:
    """What sets `delivered_at` for each outbox kind. Every job resends what is pending, whoever wrote it, so
    every job needs all of them."""
    from cve_triage import weekly
    from cve_triage.db import mark_digest_delivered, mark_watch_delivered

    return {
        "daily": lambda i: mark_digest_delivered(conn, i),
        "weekly": lambda i: weekly.mark_delivered(conn, i),
        "watch": lambda i: mark_watch_delivered(conn, i),
    }


def failure_lines(failed: list[dict[str, Any]]) -> list[str]:
    """Q-2.1-09: notifications that gave up after MAX_ATTEMPTS, named once in the next alert."""
    if not failed:
        return []
    out = [
        "",
        (
            f"⚠️ <b>{len(failed)} undelivered notification{'s' if len(failed) > 1 else ''}</b> "
            f"(gave up after {MAX_ATTEMPTS} attempts; stored in cve.notifications)"
        ),
    ]
    for n in failed[:5]:
        out.append(
            f"• {_e(_what(n))} · created {_e(str(n.get('created_at') or '')[:16])} · "
            f"{_e(str(n.get('last_error') or '')[:120])}"
        )
    if len(failed) > 5:
        out.append(f"… and {len(failed) - 5} more")
    return out


def _send(
    notifier: TelegramNotifier, caption: str, filename: str, document: str
) -> int:
    """One alert: caption on the file if it fits, otherwise message + file. Returns the alert's message_id.
    If the message goes out and the file fails, a retry sends both again (a duplicate beats a gap)."""
    if len(caption) <= MAX_CAPTION:
        return notifier.send_document(filename, document.encode(), caption)
    mid = notifier.send_message(caption)
    notifier.send_document(filename, document.encode())
    return mid


def _flush(
    outbox: Outbox,
    notifier: TelegramNotifier,
    marks: dict[str, Callable[[int], None] | None],
    only: int | None = None,
) -> tuple[dict[str, int], dict[int, str | None]]:
    """Send every pending notification (or just `only`), oldest first, one attempt each.
    Returns counts and {id: error or None}."""
    counts: dict[str, int] = {"sent": 0, "failed": 0, "pending": 0}
    results: dict[int, str | None] = {}
    for n in outbox.pending():
        if only is not None and n["id"] != only:
            continue
        try:
            mid = _send(notifier, n["caption"], n["filename"], n["document"])
        except NotifyError as exc:
            give_up = n["attempts"] + 1 >= MAX_ATTEMPTS
            outbox.record(n["id"], error=str(exc), give_up=give_up)
            counts["failed" if give_up else "pending"] += 1
            results[n["id"]] = str(exc)
            continue
        outbox.record(n["id"], message_id=mid)
        mark = marks.get(n["kind"])
        if mark:
            for rid in n["ref_ids"]:
                mark(rid)
        counts["sent"] += 1
        results[n["id"]] = None
    return counts, results


def retry(
    outbox: Outbox,
    notifier: TelegramNotifier,
    marks: dict[str, Callable[[int], None] | None],
) -> dict[str, int]:
    """Resend what is pending from the stored text (no model call). Counts: sent now, given up
    (now `failed`), still pending."""
    return _flush(outbox, notifier, marks)[0]


def _total_cost(*summaries: dict[str, Any]) -> float | None:
    found = [(x.get("usage") or {}).get("cost_usd") for x in summaries]
    costs: list[float] = [c for c in found if c is not None]
    return round(sum(costs), 4) if costs else None


def combine(
    summary: dict[str, Any], digest_md: str, deferred: dict[str, Any] | None
) -> tuple[dict[str, Any], str, list[int]]:
    """Fold the backlog pass into the daily alert: its P1s (tagged), one counts line, both digests."""
    if not deferred:
        return summary, digest_md, [summary["run_id"]]
    dp1 = [{**r, "backlog": True} for r in deferred.get("p1") or []]
    # a pair deferred this morning is a rule-floor P1 in the main run and assessed in the pass: keep one
    by_key = {(r["cve_id"], r["host_id"]): r for r in (summary.get("p1") or []) + dp1}
    merged = {
        **summary,
        "p1": sorted(
            by_key.values(),
            key=lambda r: (-(r.get("cvss") or 0), r["host_id"], r["cve_id"]),
        ),
        "backlog_pass": {
            "assessed": (deferred.get("assessment") or {}).get("llm", 0),
            "p1": len(dp1),
            "left": (deferred.get("backlog") or {}).get("left", 0),
        },
        # the alert's cost line is the whole morning: daily run + backlog pass
        "usage": {
            **(summary.get("usage") or {}),
            "cost_usd": _total_cost(summary, deferred),
        },
    }
    md = digest_md + "\n---\n\n" + deferred.get("digest", "")
    return merged, md, [summary["run_id"], deferred["run_id"]]


def deliver_daily(
    summary: dict[str, Any],
    digest_md: str,
    notifier: TelegramNotifier,
    mode: str,
    mark_delivered: Callable[[int], None] | None = None,
    deferred: dict[str, Any] | None = None,
    outbox: Outbox | None = None,
    marks: dict[str, Callable[[int], None] | None] | None = None,
) -> dict[str, Any]:
    """Resend anything pending, then store and send today's alert (+ digest file) if the mode asks for
    it. Never raises on a failed send: the runs are already stored and the alert stays pending.
    `deferred` is the summary of the same morning's backlog pass (P1s from it count for p1 mode).
    `marks` maps outbox kinds to their delivered-marker (default: daily -> mark_delivered)."""
    outbox = outbox if outbox is not None else MemoryOutbox()
    marks = marks if marks is not None else {"daily": mark_delivered}
    summary, digest_md, run_ids = combine(summary, digest_md, deferred)
    p1 = len(summary.get("p1") or [])
    retried = (
        _flush(outbox, notifier, marks)[0] if outbox.pending() else None
    )  # older first
    failed = outbox.unreported_failures() if mode != "off" else []
    res: dict[str, Any] = {"mode": mode}
    # a quiet day in p1 mode stays quiet unless a notification gave up: that must not vanish
    if mode == "off" or (mode == "p1" and p1 == 0 and not failed):
        res.update(sent=False, reason="no new P1" if mode == "p1" else "off")
    else:
        nid = outbox.add(
            "daily",
            run_ids,
            daily_alert({**summary, "undelivered": failed}),
            f"cve-digest-run-{summary['run_id']}.md",
            digest_md,
        )
        outbox.mark_reported(
            [n["id"] for n in failed]
        )  # the stored alert carries the warning
        error = _flush(outbox, notifier, marks, only=nid)[1][nid]
        res.update(sent=True, p1=p1) if error is None else res.update(
            sent=False, error=error, notification_id=nid
        )
    if retried:
        res["retried"] = retried
    return res


def retry_main() -> None:
    """`--retry`: resend pending notifications now, as the agent role, whatever TRIAGE_NOTIFY says."""
    import json

    from cve_triage.db import (
        PostgresStore,
        require_agent_credentials,
        require_least_privilege,
    )

    n = TelegramNotifier.from_env()
    if n is None:
        raise SystemExit("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID are not set")
    require_agent_credentials()
    store = PostgresStore()
    try:
        require_least_privilege(store.conn)
        box = PostgresOutbox(store.conn)
        res = retry(box, n, delivered_marks(store.conn))
        failed = box.unreported_failures()
    finally:
        store.close()
    print(
        json.dumps(
            {
                **res,
                "undelivered": [
                    {"id": f["id"], "what": _what(f), "error": f["last_error"]}
                    for f in failed
                ],
            },
            indent=2,
            default=str,
        )
    )
    if res["failed"] or res["pending"]:
        raise SystemExit(3)


def main() -> None:
    args = sys.argv[1:]
    if "--retry" in args:
        return retry_main()
    if "--test" not in args:
        raise SystemExit("usage: python -m cve_triage.notify --test | --retry")
    n = TelegramNotifier.from_env()
    if n is None:
        raise SystemExit("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID are not set")
    try:
        mid = n.send_message(
            "✅ <b>agent-ops-lab</b> · test message from the CVE triage notifier"
        )
    except NotifyError as exc:
        raise SystemExit(str(exc)) from None
    print(f"sent, message_id={mid}")


if __name__ == "__main__":
    main()
