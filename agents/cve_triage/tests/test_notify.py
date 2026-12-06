"""Telegram delivery (Q-2.1-05): offline, httpx.MockTransport instead of the Bot API."""

import fixtures as fx
import httpx
import pytest
from test_checkpoint_b import FakeAssessor, go, inv  # noqa: F401  (inv is a fixture)

from cve_triage import notify
from cve_triage.db import MemoryStore

TOKEN = "123456:SECRET-TOKEN"


class Api:
    """Records Bot API calls; `fail` makes every call answer like Telegram does on errors."""

    def __init__(self, fail=None, raise_exc=None):
        self.calls, self.fail, self.raise_exc = [], fail, raise_exc

    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.raise_exc:
            raise self.raise_exc
        method = request.url.path.rsplit("/", 1)[-1]
        self.calls.append((method, request.content))
        if self.fail:
            return httpx.Response(400, json={"ok": False, "description": self.fail})
        return httpx.Response(
            200, json={"ok": True, "result": {"message_id": len(self.calls)}}
        )

    def notifier(self):
        return notify.TelegramNotifier(
            TOKEN,
            "4242",
            client=httpx.Client(transport=httpx.MockTransport(self.handler)),
        )


def summary(p1=(), **kw):
    s = {
        "run_id": 9,
        "window_start": "2026-11-27T06:00:00+00:00",
        "window_end": "2026-11-28T06:00:00+00:00",
        "assessment": {"affected_pairs": 242, "llm": 40, "rule-only": 75, "cap": 124},
        "final_priority": {"P1": len(p1), "P2": 30},
        "guard": {"passed": 239},
        "usage": {"cost_usd": 0.1234},
        "p1": list(p1),
    }
    s.update(kw)
    return s


def p1row(i=1, **kw):
    r = {
        "host_id": "dc-ad-01",
        "cve_id": f"CVE-2026-{96000 + i}",
        "cvss": 8.8,
        "kev": False,
        "route": "llm",
        "rule_priority": "P2",
        "action": "Patch DNS Server this week.",
    }
    r.update(kw)
    return r


def test_mode_from_env(monkeypatch):
    monkeypatch.delenv("TRIAGE_NOTIFY", raising=False)
    assert notify.mode_from_env() == "off"
    monkeypatch.setenv("TRIAGE_NOTIFY", " P1 ")
    assert notify.mode_from_env() == "p1"
    monkeypatch.setenv("TRIAGE_NOTIFY", "email")
    with pytest.raises(SystemExit):
        notify.mode_from_env()


def test_from_env_needs_both_values(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)
    assert notify.TelegramNotifier.from_env() is None
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "4242")
    assert notify.TelegramNotifier.from_env().chat_id == "4242"


def test_p1_mode_stays_silent_without_p1():
    api, marked = Api(), []
    res = notify.deliver_daily(
        summary(), "# digest", api.notifier(), "p1", marked.append
    )
    assert (
        res == {"mode": "p1", "sent": False, "reason": "no new P1"}
        and api.calls == []
        and marked == []
    )


def test_p1_alert_sends_digest_with_caption_and_marks_delivered():
    api, marked = Api(), []
    res = notify.deliver_daily(
        summary([p1row(1, kev=True), p1row(2)]),
        "# CVE triage digest · run 9\n",
        api.notifier(),
        "p1",
        marked.append,
    )
    assert res == {"mode": "p1", "sent": True, "p1": 2} and marked == [9]
    [(method, body)] = api.calls
    assert method == "sendDocument"
    assert b"cve-digest-run-9.md" in body and b"# CVE triage digest" in body
    assert b"2 new P1" in body and b"CVE-2026-96001" in body and b"KEV" in body
    assert "model P2→P1".encode() in body


def test_always_mode_sends_even_without_p1():
    api = Api()
    res = notify.deliver_daily(summary(), "# d", api.notifier(), "always")
    assert res["sent"] and "no new P1" in notify.daily_alert(summary())


def test_long_alert_goes_as_message_then_file():
    api = Api()
    rows = [p1row(i, action="x" * 200) for i in range(15)]
    text = notify.daily_alert(summary(rows))
    assert (
        len(text) > notify.MAX_CAPTION and "and 5 more in the attached digest" in text
    )
    notify.deliver_daily(summary(rows), "# d", api.notifier(), "p1")
    assert [m for m, _ in api.calls] == ["sendMessage", "sendDocument"]


def test_html_is_escaped():
    text = notify.daily_alert(summary([p1row(action="<script>alert(1)</script> & co")]))
    assert "<script>" not in text and "&lt;script&gt;" in text and "&amp; co" in text


def test_api_error_is_reported_without_token_and_not_marked():
    api, marked = Api(fail=f"Unauthorized for bot{TOKEN}"), []
    res = notify.deliver_daily(
        summary([p1row()]), "# d", api.notifier(), "p1", marked.append
    )
    assert (
        res["sent"] is False
        and TOKEN not in res["error"]
        and "Unauthorized" in res["error"]
        and marked == []
    )


def test_network_error_never_leaks_the_url():
    api = Api(
        raise_exc=httpx.ConnectError(
            f"cannot reach https://api.telegram.org/bot{TOKEN}/sendDocument"
        )
    )
    res = notify.deliver_daily(summary([p1row()]), "# d", api.notifier(), "p1")
    assert (
        res["sent"] is False and res["error"] == "telegram sendDocument: ConnectError"
    )
    assert TOKEN not in str(res)


def test_run_summary_lists_new_p1_rows(inv):  # noqa: F811
    store = MemoryStore()
    s = go(store, inv, fx.ALL, FakeAssessor())
    assert len(s["p1"]) == s["final_priority"]["P1"] == 3
    assert {
        "host_id",
        "cve_id",
        "cvss",
        "kev",
        "route",
        "rule_priority",
        "action",
    } <= set(s["p1"][0])
    assert [r["cvss"] or 0 for r in s["p1"]] == sorted(
        (r["cvss"] or 0 for r in s["p1"]), reverse=True
    )
    api = Api()
    res = notify.deliver_daily(
        s, s["digest"], api.notifier(), "p1", store.mark_digest_delivered
    )
    assert res["sent"] and store.delivered == {s["run_id"]}
