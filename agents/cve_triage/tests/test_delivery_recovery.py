"""Q-2.1-09: P1 delivery is recoverable (review #1).

Every alert and weekly digest is stored in an outbox *before* it is sent. A failed send stays
`pending` (payload, attempts, last error); the next run resends it before anything else, and
`python -m cve_triage.notify --retry` does the same by hand. After 2 failed attempts it is
`failed`, and the next alert says so. A retry resends the stored text: no model call.

Written failing first (step 1). Before the fix, a failed send left nothing behind, so the next
quiet morning reported "no new P1" and the P1 was lost.
"""

import fixtures as fx
from test_checkpoint_b import FakeAssessor, go, inv  # noqa: F401  (inv is a fixture)
from test_notify import Api, p1row, summary
from test_weekly import data as week

from cve_triage import notify, weekly
from cve_triage.db import MemoryStore


def failed_daily(outbox, marked):
    return notify.deliver_daily(
        summary([p1row()]),
        "# digest run 9",
        Api(fail="Bad Gateway").notifier(),
        "p1",
        marked.append,
        outbox=outbox,
    )


def test_failed_send_is_stored_as_pending():
    outbox, marked = notify.MemoryOutbox(), []
    res = failed_daily(outbox, marked)
    assert res["sent"] is False and "Bad Gateway" in res["error"] and marked == []
    [n] = outbox.rows.values()
    assert (
        n["kind"] == "daily"
        and n["ref_ids"] == [9]
        and n["status"] == "pending"
        and n["attempts"] == 1
    )
    assert "Bad Gateway" in n["last_error"] and n["message_id"] is None
    assert (
        n["filename"] == "cve-digest-run-9.md"
        and n["document"] == "# digest run 9"
        and "1 new P1" in n["caption"]
    )


def test_next_quiet_run_resends_the_pending_alert_first():
    outbox, marked = notify.MemoryOutbox(), []
    failed_daily(outbox, marked)
    ok = Api()
    res = notify.deliver_daily(
        summary(run_id=10),
        "# digest run 10",
        ok.notifier(),
        "p1",
        marked.append,
        outbox=outbox,
    )
    # today has no P1, but yesterday's lost alert goes out: the failure no longer reads as "no new P1"
    assert res["retried"] == {"sent": 1, "failed": 0, "pending": 0}
    [(method, body)] = ok.calls
    assert (
        method == "sendDocument"
        and b"cve-digest-run-9.md" in body
        and b"CVE-2026-96001" in body
    )
    [n] = outbox.rows.values()
    assert (
        n["status"] == "sent"
        and n["message_id"] == 1
        and n["attempts"] == 2
        and marked == [9]
    )


def test_retry_command_resends_the_stored_digest_without_model_calls(inv):  # noqa: F811
    store, llm, outbox = MemoryStore(), FakeAssessor(), notify.MemoryOutbox()
    s = go(store, inv, fx.ALL, llm)
    calls = len(llm.calls)
    notify.deliver_daily(
        s,
        s["digest"],
        Api(fail="Too Many Requests").notifier(),
        "p1",
        store.mark_digest_delivered,
        outbox=outbox,
    )
    assert store.delivered == set()
    ok = Api()
    res = notify.retry(outbox, ok.notifier(), {"daily": store.mark_digest_delivered})
    assert res == {"sent": 1, "failed": 0, "pending": 0}
    assert (
        store.delivered == {s["run_id"]} and len(llm.calls) == calls
    )  # 0 extra model calls
    [n] = outbox.rows.values()
    assert n["status"] == "sent" and n["message_id"] == 1
    assert s["digest"].encode()[:40] in ok.calls[0][1]


def test_retry_with_nothing_pending_calls_nobody():
    api = Api()
    assert notify.retry(notify.MemoryOutbox(), api.notifier(), {}) == {
        "sent": 0,
        "failed": 0,
        "pending": 0,
    }
    assert api.calls == []


def test_second_failure_gives_up_and_the_next_alert_says_so():
    outbox, marked = notify.MemoryOutbox(), []
    failed_daily(outbox, marked)
    res = notify.retry(
        outbox, Api(fail="Bad Gateway").notifier(), {"daily": marked.append}
    )
    assert res == {"sent": 0, "failed": 1, "pending": 0}
    [n] = outbox.rows.values()
    assert n["status"] == "failed" and n["attempts"] == 2 and marked == []
    # a later retry leaves it alone
    quiet = Api()
    assert (
        notify.retry(outbox, quiet.notifier(), {"daily": marked.append})["sent"] == 0
        and quiet.calls == []
    )
    # the next alert carries a warning line, once
    ok = Api()
    notify.deliver_daily(
        summary([p1row(2)], run_id=11),
        "# d11",
        ok.notifier(),
        "p1",
        marked.append,
        outbox=outbox,
    )
    assert b"undelivered" in ok.calls[0][1] and b"run 9" in ok.calls[0][1]
    again = Api()
    notify.deliver_daily(
        summary([p1row(3)], run_id=12),
        "# d12",
        again.notifier(),
        "p1",
        marked.append,
        outbox=outbox,
    )
    assert b"undelivered" not in again.calls[0][1]


def test_failed_weekly_digest_is_stored_and_retried():
    outbox, marked = notify.MemoryOutbox(), []
    res = weekly.deliver(
        week(),
        "# weekly md",
        7,
        Api(fail="Bad Gateway").notifier(),
        marked.append,
        outbox=outbox,
    )
    assert res["sent"] is False
    [n] = outbox.rows.values()
    assert n["kind"] == "weekly" and n["ref_ids"] == [7] and n["status"] == "pending"
    ok = Api()
    assert notify.retry(outbox, ok.notifier(), {"weekly": marked.append}) == {
        "sent": 1,
        "failed": 0,
        "pending": 0,
    }
    assert marked == [7] and b"# weekly md" in ok.calls[0][1]
