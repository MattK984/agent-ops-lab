"""Deferred (backlog) pass, Q-2.1-05 step 4.

First run with cap 2 on the fixture estate: model gets CVE-2026-1001 (web-ob-01) and -1002 (pay-gw-01,
KEV); deferred are -1005 (fw-edge-01, 9.8), -1013 (virt-vc-01, 9.8) and -1008 (dc-ad-01, 8.1).
"""

import os

import fixtures as fx
import httpx
import pytest
from test_checkpoint_b import NOW, FakeAssessor, embed, go, inv  # noqa: F401  (inv is a fixture)

from cve_triage import notify, triage
from cve_triage.assess import Outcome
from cve_triage.db import MemoryStore
from cve_triage.matcher import Inventory

DSN = os.getenv("TEST_DATABASE_URL")
DEFERRED = [
    ("CVE-2026-1005", "fw-edge-01"),
    ("CVE-2026-1013", "virt-vc-01"),
    ("CVE-2026-1008", "dc-ad-01"),
]


def backlog_pass(store, inv, assessor, cap=2):  # noqa: F811
    return triage.run(
        store,
        inv,
        assessor=assessor,
        embedder=embed,
        source=triage.SOURCE_DEFERRED,
        deferred_cap=cap,
        settings={"price_in": 1.0, "price_out": 5.0},
    )


def keys(rows):
    return [(r["cve_id"], r["host_id"]) for r in rows]


def test_backlog_order_kev_then_cvss_then_age(inv):  # noqa: F811
    store = MemoryStore()
    go(store, inv, fx.ALL, FakeAssessor(), cap=2)
    assert keys(store.deferred_backlog()) == DEFERRED


def test_pass_assesses_the_first_n_and_reports_what_is_left(inv):  # noqa: F811
    store, llm = MemoryStore(), FakeAssessor()
    main = go(store, inv, fx.ALL, llm, cap=2)
    s = backlog_pass(store, inv, llm, cap=2)
    assert llm.calls[-1] == DEFERRED[:2]  # no NVD, only the picked backlog pairs
    assert s["pass"] == "deferred" and s["fetched"] == 0
    assert s["assessment"]["llm"] == 2 and s["stored_analyses"] == 2
    assert s["backlog"] == {"before": 3, "picked": 2, "retired": 0, "left": 1}
    assert keys(store.deferred_backlog()) == DEFERRED[2:]
    # zero-width window at the last ok end: the next daily run still continues where `main` stopped
    run = store.runs[s["run_id"]]
    assert run["status"] == "ok" and run["window_start"] == run["window_end"]
    start, _ = triage.compute_window(store, NOW, 7)
    assert start == triage._parse_ts(main["window_end"]) - triage.OVERLAP
    assert (
        "· backlog pass" in s["digest"]
        and "Deferred pairs worked: 2 of 3" in s["digest"]
    )
    # the P1 found in the backlog is in the summary for the alert
    assert [r["cve_id"] for r in s["p1"]] == ["CVE-2026-1005"]


def test_failed_model_call_goes_back_to_the_backlog(inv):  # noqa: F811
    store = MemoryStore()
    go(store, inv, fx.ALL, FakeAssessor(), cap=2)
    flaky = FakeAssessor(
        lambda c: Outcome(None, "RateLimitError") if c.cve_id == "CVE-2026-1005" else {}
    )
    s = backlog_pass(store, inv, flaky, cap=2)
    assert s["backlog"]["left"] == 2
    assert keys(store.deferred_backlog()) == [
        DEFERRED[0],
        DEFERRED[2],
    ]  # retried first next time


def test_empty_backlog_is_a_quiet_ok_run(inv):  # noqa: F811
    store, llm = MemoryStore(), FakeAssessor()
    go(store, inv, fx.ALL, llm)  # cap 40: nothing deferred
    s = backlog_pass(store, inv, llm, cap=40)
    assert (
        s["backlog"] == {"before": 0, "picked": 0, "retired": 0, "left": 0}
        and len(llm.calls) == 1
    )
    assert "Nothing new or changed" in s["digest"]


def test_alert_folds_in_the_backlog_pass(inv):  # noqa: F811
    store, llm = MemoryStore(), FakeAssessor()
    go(store, inv, fx.ALL, llm, cap=2)
    # a quiet next morning: no new pairs, but the backlog pass finds a P1
    main = go(
        store, inv, [], llm, now=NOW + triage.timedelta(days=1), cap=2
    )  # empty NVD window
    assert main["p1"] == []
    s = backlog_pass(store, inv, llm, cap=2)
    sent = []

    def handler(req):
        sent.append(req.content)
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

    n = notify.TelegramNotifier(
        "1:T", "42", client=httpx.Client(transport=httpx.MockTransport(handler))
    )
    res = notify.deliver_daily(
        main, main["digest"], n, "p1", store.mark_digest_delivered, deferred=s
    )
    assert res == {"mode": "p1", "sent": True, "p1": 1}
    body = sent[0]
    assert b"CVE-2026-1005" in body and b"from backlog" in body
    assert "Backlog pass: 2 assessed (1 P1) · 1 still deferred".encode() in body
    assert b"backlog pass" in body  # both digests in the attachment
    total = main["usage"]["cost_usd"] + s["usage"]["cost_usd"]
    assert main["usage"]["cost_usd"] == 0 and total > 0
    assert (
        f"Cost ${total:.4f}".encode() in body
    )  # the whole morning, not just the main run
    assert store.delivered == {main["run_id"], s["run_id"]}


def test_p1_mode_stays_silent_when_neither_pass_has_p1(inv):  # noqa: F811
    store, llm = MemoryStore(), FakeAssessor()
    go(store, inv, fx.ALL, llm)
    main = go(store, inv, [], llm, now=NOW + triage.timedelta(days=1))
    s = backlog_pass(store, inv, llm)
    n = notify.TelegramNotifier(
        "1:T",
        "42",
        client=httpx.Client(
            transport=httpx.MockTransport(lambda r: pytest.fail("must not send"))
        ),
    )
    assert (
        notify.deliver_daily(main, main["digest"], n, "p1", deferred=s)["sent"] is False
    )


def test_same_pair_in_both_passes_is_listed_once(inv):  # noqa: F811
    store, llm = MemoryStore(), FakeAssessor()
    main = go(
        store, inv, fx.ALL, llm, cap=2
    )  # CVE-2026-1005 deferred: rule-floor P1 in this run
    s = backlog_pass(store, inv, llm, cap=2)  # ... and model-assessed P1 in the pass
    merged, _, run_ids = notify.combine(main, main["digest"], s)
    rows = [r for r in merged["p1"] if r["cve_id"] == "CVE-2026-1005"]
    assert len(rows) == 1 and rows[0]["backlog"] and rows[0]["route"] == "llm"
    assert len(merged["p1"]) == 3 and run_ids == [main["run_id"], s["run_id"]]


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_backlog_sql_and_pass_against_postgres_as_cve_agent():
    from cve_triage.db import PostgresStore

    store = PostgresStore(DSN)
    inv = Inventory.load(fx.INVENTORY)  # noqa: F811  (local, not the fixture)
    try:
        with store.conn.transaction(force_rollback=True):
            with store.conn.cursor() as cur:
                cur.execute("SET LOCAL ROLE cve_agent")
            # isolate from anything else in the test database
            before = {(r["cve_id"], r["host_id"]) for r in store.deferred_backlog()}
            llm = FakeAssessor()
            main = triage.run(
                store,
                inv,
                lambda a, b: iter([fx.ALL]),
                assessor=llm,
                embedder=embed,
                settings={"cap": 2},
                start_override="2020-01-01T00:00:00",
                end_override="2020-01-08T00:00:00",
            )
            mine = [k for k in keys(store.deferred_backlog()) if k not in before]
            assert mine == DEFERRED
            s = triage.run(
                store,
                inv,
                assessor=llm,
                embedder=embed,
                source=triage.SOURCE_DEFERRED,
                deferred_cap=2 + len(before),
                settings={"cap": 2 + len(before)},
            )
            assert s["assessment"]["llm"] >= 2
            left = [k for k in keys(store.deferred_backlog()) if k not in before]
            assert left == DEFERRED[2:]
            with store.conn.cursor() as cur:
                cur.execute(
                    "SELECT window_start = window_end, status FROM cve.runs WHERE id = %s",
                    (s["run_id"],),
                )
                assert cur.fetchone() == (True, "ok")
            assert store.last_ok_window_end() >= triage._parse_ts(main["window_end"])
    finally:
        store.close()
