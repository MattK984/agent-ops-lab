"""Digest delivery via Telegram (Q-2.1-05).

    TRIAGE_NOTIFY=off     no delivery (default; manual runs stay silent)
    TRIAGE_NOTIFY=p1      daily alert only when the run has new or changed P1s
    TRIAGE_NOTIFY=always  alert after every run (testing)

The alert is a short HTML message (P1 rows, run counts) plus the run's full markdown digest
as a .md attachment. Only TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are read. The token is part
of every Bot API URL, so errors are reported by type and API description only, never with the
request URL.

    python -m cve_triage.notify --test     # one test message to the configured chat
"""

from __future__ import annotations

import html
import os
import sys
from collections.abc import Callable
from typing import Any

import httpx

API = "https://api.telegram.org"
MODES = ("off", "p1", "always")
MAX_TEXT = 4096       # Telegram message limit
MAX_CAPTION = 1024    # Telegram document caption limit
MAX_P1_ROWS = 10


class NotifyError(RuntimeError):
    """Delivery failed; the message never contains the bot token."""


def mode_from_env() -> str:
    mode = (os.getenv("TRIAGE_NOTIFY") or "off").strip().lower()
    if mode not in MODES:
        raise SystemExit(f"TRIAGE_NOTIFY must be one of {MODES}, not {mode!r}")
    return mode


class TelegramNotifier:
    def __init__(self, token: str, chat_id: str, client: httpx.Client | None = None, api: str = API):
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
            desc = str(body.get("description", f"HTTP {r.status_code}")).replace(self._token, "***")
            raise NotifyError(f"telegram {method}: {desc}")
        return body["result"]

    def send_message(self, text: str) -> int:
        res = self._call("sendMessage", data={"chat_id": self.chat_id, "text": text[:MAX_TEXT],
                                               "parse_mode": "HTML", "disable_web_page_preview": "true"})
        return res["message_id"]

    def send_document(self, filename: str, content: bytes, caption: str = "") -> int:
        res = self._call("sendDocument", data={"chat_id": self.chat_id, "caption": caption[:MAX_CAPTION],
                                                "parse_mode": "HTML"},
                         files={"document": (filename, content, "text/markdown")})
        return res["message_id"]


def _e(v: Any) -> str:
    return html.escape(str(v if v is not None else "–"), quote=False)


def daily_alert(summary: dict[str, Any]) -> str:
    """Short HTML alert for one run (P1 rows first, then counts)."""
    s = summary
    p1 = s.get("p1") or []
    a = s.get("assessment") or {}
    prio = s.get("final_priority") or {}
    head = (f"🔴 <b>CVE triage · {len(p1)} new P1</b>" if p1 else "🟢 <b>CVE triage · no new P1</b>")
    lines = [head, f"Run {_e(s.get('run_id'))} · {_e(str(s.get('window_start', ''))[:16])} → "
                   f"{_e(str(s.get('window_end', ''))[:16])} UTC", ""]
    for r in p1[:MAX_P1_ROWS]:
        tags = " · ".join(t for t in ("KEV" if r.get("kev") else "",
                                      "from backlog" if r.get("backlog") else "",
                                      f"model {r['rule_priority']}→P1" if r.get("route") == "llm"
                                      and r.get("rule_priority") != "P1" else "",
                                      "rule only" if r.get("route") != "llm" else "") if t)
        lines.append(f"• <b>{_e(r['host_id'])}</b> "
                     f"<a href=\"https://nvd.nist.gov/vuln/detail/{_e(r['cve_id'])}\">{_e(r['cve_id'])}</a> "
                     f"CVSS {_e(r.get('cvss'))}" + (f" · {_e(tags)}" if tags else ""))
        if r.get("rejected") or r.get("guard_result") == "rejected":
            # Q-2.1-08: never the rejected model text, only the rule floor
            lines.append(f"  ↳ model output rejected · rule floor {_e(r.get('rule_priority') or 'P1')}")
        elif r.get("action"):
            act = " ".join(str(r["action"]).split())
            lines.append(f"  ↳ {_e(act[:160] + ('…' if len(act) > 160 else ''))}")
    if len(p1) > MAX_P1_ROWS:
        lines.append(f"… and {len(p1) - MAX_P1_ROWS} more in the attached digest")
    if p1:
        lines.append("")
    lines.append(f"Affected pairs {_e(a.get('affected_pairs', 0))} · new/changed "
                 f"{_e(sum(prio.values()))} (P1 {_e(prio.get('P1', 0))} / P2 {_e(prio.get('P2', 0))} / "
                 f"P3 {_e(prio.get('P3', 0))} / P4 {_e(prio.get('P4', 0))})")
    g = s.get("guard") or {}
    guard = " / ".join(str(g.get(k, 0)) for k in ("passed", "corrected", "rejected")) if g else "–"
    lines.append(f"Model {_e(a.get('llm', 0))} · rule only {_e(a.get('rule-only', 0))} · "
                 f"deferred {_e(a.get('cap', 0))} · guard {_e(guard)}")
    bp = s.get("backlog_pass")
    if bp:
        lines.append(f"Backlog pass: {_e(bp['assessed'])} assessed ({_e(bp['p1'])} P1) · "
                     f"{_e(bp['left'])} still deferred")
    cost = (s.get("usage") or {}).get("cost_usd")
    if cost is not None:
        lines.append(f"Cost ${cost:.4f}")
    return "\n".join(lines)


def _total_cost(*summaries: dict[str, Any]) -> float | None:
    costs = [(x.get("usage") or {}).get("cost_usd") for x in summaries]
    costs = [c for c in costs if c is not None]
    return round(sum(costs), 4) if costs else None


def combine(summary: dict[str, Any], digest_md: str, deferred: dict[str, Any] | None
            ) -> tuple[dict[str, Any], str, list[int]]:
    """Fold the backlog pass into the daily alert: its P1s (tagged), one counts line, both digests."""
    if not deferred:
        return summary, digest_md, [summary["run_id"]]
    dp1 = [{**r, "backlog": True} for r in deferred.get("p1") or []]
    # a pair deferred this morning is a rule-floor P1 in the main run and assessed in the pass: keep one
    by_key = {(r["cve_id"], r["host_id"]): r for r in (summary.get("p1") or []) + dp1}
    merged = {**summary, "p1": sorted(by_key.values(),
                                      key=lambda r: (-(r.get("cvss") or 0), r["host_id"], r["cve_id"])),
              "backlog_pass": {"assessed": (deferred.get("assessment") or {}).get("llm", 0), "p1": len(dp1),
                               "left": (deferred.get("backlog") or {}).get("left", 0)},
              # the alert's cost line is the whole morning: daily run + backlog pass
              "usage": {**(summary.get("usage") or {}), "cost_usd": _total_cost(summary, deferred)}}
    md = digest_md + "\n---\n\n" + deferred.get("digest", "")
    return merged, md, [summary["run_id"], deferred["run_id"]]


def deliver_daily(summary: dict[str, Any], digest_md: str, notifier: TelegramNotifier, mode: str,
                  mark_delivered: Callable[[int], None] | None = None,
                  deferred: dict[str, Any] | None = None) -> dict[str, Any]:
    """Send the alert (+ digest file) if the mode asks for it. Never raises: the runs are already stored.
    `deferred` is the summary of the same morning's backlog pass (P1s from it count for p1 mode)."""
    summary, digest_md, run_ids = combine(summary, digest_md, deferred)
    p1 = len(summary.get("p1") or [])
    if mode == "off" or (mode == "p1" and p1 == 0):
        return {"mode": mode, "sent": False, "reason": "no new P1" if mode == "p1" else "off"}
    try:
        text = daily_alert(summary)
        if len(text) <= MAX_CAPTION:
            notifier.send_document(f"cve-digest-run-{summary['run_id']}.md", digest_md.encode(), text)
        else:
            notifier.send_message(text)
            notifier.send_document(f"cve-digest-run-{summary['run_id']}.md", digest_md.encode())
        if mark_delivered:
            for rid in run_ids:
                mark_delivered(rid)
        return {"mode": mode, "sent": True, "p1": p1}
    except NotifyError as exc:
        return {"mode": mode, "sent": False, "error": str(exc)}


def main() -> None:
    if "--test" not in sys.argv[1:]:
        raise SystemExit("usage: python -m cve_triage.notify --test")
    n = TelegramNotifier.from_env()
    if n is None:
        raise SystemExit("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID are not set")
    try:
        mid = n.send_message("✅ <b>agent-ops-lab</b> · test message from the CVE triage notifier")
    except NotifyError as exc:
        raise SystemExit(str(exc)) from None
    print(f"sent, message_id={mid}")


if __name__ == "__main__":
    main()
