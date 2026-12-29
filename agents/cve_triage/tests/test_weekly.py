"""Weekly digest (Q-2.1-05 step 3): rendering offline, SQL against a throwaway Postgres.

The Postgres test needs TEST_DATABASE_URL (see test_postgres_store.py) with
db/migrations/002 and 003 applied; it runs inside a rolled-back transaction and switches to
the cve_agent role for the reads and writes the scheduled job does.
"""

import os
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta

import fixtures as fx
import httpx
import pytest

from cve_triage import explain, notify, weekly
from cve_triage.matcher import Inventory

END = datetime(2026, 11, 30, 6, 0, tzinfo=UTC)
DSN = os.getenv("TEST_DATABASE_URL")


def row(
    cve,
    host,
    prio,
    route="llm",
    rule=None,
    cvss=8.8,
    kev=False,
    days_ago=1,
    guard="passed",
    review=False,
    action="Patch this week.",
):
    return {
        "cve_id": cve,
        "host_id": host,
        "final_priority": prio,
        "rule_priority": rule or prio,
        "guard_result": guard,
        "needs_review": review,
        "recommended_action": action,
        "created_at": END - timedelta(days=days_ago),
        "route": route,
        "cvss": cvss,
        "kev": kev,
        "deferred": route == "cap",
    }


def data(**kw):
    d = {
        "week_start": END - timedelta(days=7),
        "week_end": END,
        "open_days": 30,
        "runs": {
            "ok": {"status": "ok", "n": 6, "fetched": 31000, "cost": 0.42},
            "failed": {"status": "failed", "n": 1, "fetched": 0, "cost": None},
        },
        "activity": [
            {
                "route": "llm",
                "guard_result": "passed",
                "rule_priority": "P2",
                "final_priority": "P1",
                "n": 11,
                "tin": 33000,
                "tout": 7000,
            },
            {
                "route": "llm",
                "guard_result": "passed",
                "rule_priority": "P2",
                "final_priority": "P2",
                "n": 29,
                "tin": 80000,
                "tout": 16000,
            },
            {
                "route": "llm",
                "guard_result": "rejected",
                "rule_priority": "P2",
                "final_priority": "P2",
                "n": 2,
                "tin": 0,
                "tout": 0,
            },
            {
                "route": "rule-only",
                "guard_result": "passed",
                "rule_priority": "P3",
                "final_priority": "P3",
                "n": 75,
                "tin": 0,
                "tout": 0,
            },
            {
                "route": "cap",
                "guard_result": "passed",
                "rule_priority": "P2",
                "final_priority": "P2",
                "n": 124,
                "tin": 0,
                "tout": 0,
            },
        ],
        "alerts_delivered": 3,
        "open": [
            row("CVE-2026-96002", "dc-ad-01", "P1", rule="P2", cvss=8.8),
            row(
                "CVE-2026-1002",
                "pay-gw-01",
                "P1",
                cvss=9.8,
                kev=True,
                action="Patch | now <b>",
            ),
            row("CVE-2026-105020", "dc-ad-01", "P2", cvss=7.8),
            row("CVE-2026-1", "app-01", "P3", route="rule-only", cvss=5.0),
            row("CVE-2026-2", "dc-ad-01", "P2", route="cap", cvss=7.1),
            row("CVE-2026-3", "dc-ad-01", "P2", guard="rejected", review=True),
        ],
        "backlog": {"start": 72, "end": 124},
    }
    d.update(kw)
    return d


def test_stats():
    st = weekly.stats(data())
    assert (st["runs_ok"], st["runs_failed"], st["cves_fetched"]) == (6, 1, 31000)
    assert (st["analyses"], st["model"], st["rule_only"], st["deferred"]) == (
        241,
        42,
        75,
        124,
    )
    assert (st["raised"], st["lowered"]) == (
        11,
        0,
    )  # rejected rows don't count as model changes
    assert st["guard"] == {"passed": 239, "corrected": 0, "rejected": 2}
    assert (st["tokens_in"], st["tokens_out"], st["cost_usd"]) == (113000, 23000, 0.42)
    assert st["open"] == {
        "P1": 2,
        "P2": 2,
        "P3": 1,
        "P4": 0,
    }  # deferred pair not counted as assessed P2
    assert (st["open_deferred"], st["open_needs_review"]) == (1, 1)
    assert (st["backlog_start"], st["backlog_end"]) == (72, 124)


def test_render():
    md = weekly.render(data())
    assert md.startswith("# CVE triage · weekly digest")
    assert "| 2 | 2 | 1 | 0 | 1 | 1 |" in md
    assert "### P1 · 2" in md and md.index("CVE-2026-1002") < md.index(
        "CVE-2026-96002"
    )  # CVSS order
    assert (
        "model P2→P1" in md and "KEV" in md and "Patch / now <b>" in md
    )  # pipes escaped
    assert "| dc-ad-01 | 1 | 2 | 0 | 0 | 1 |" in md
    assert "| Runs ok / failed | 6 / 1 |" in md and "31,000" in md
    assert "raised 11 · lowered 0" in md and "$0.4200" in md
    assert "72 → 124 (+52)" in md


def test_render_empty_week():
    md = weekly.render(
        data(
            runs={},
            activity=[],
            open=[],
            alerts_delivered=0,
            backlog={"start": 0, "end": 0},
        )
    )
    assert (
        "### P1 · 0\nNone." in md
        and "| Runs ok / failed | 0 / 0 |" in md
        and "Per host" not in md
    )


def test_caption_fits_and_escapes():
    c = weekly.caption(data())
    assert len(c) <= notify.MAX_CAPTION and c.startswith(
        "⚠️"
    )  # a failed run marks the week
    assert "P1 2 · P2 2" in c and "backlog 72 → 124" in c
    assert weekly.caption(
        data(runs={"ok": {"n": 7, "fetched": 1, "cost": None}})
    ).startswith("📋")


def test_deliver_sends_file_and_marks():
    calls, marked = [], []

    def handler(req):
        calls.append(req.url.path.rsplit("/", 1)[-1])
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

    n = notify.TelegramNotifier(
        "1:T", "42", client=httpx.Client(transport=httpx.MockTransport(handler))
    )
    assert weekly.deliver(data(), "# md", 7, n, marked.append) == {"sent": True}
    assert calls == ["sendDocument"] and marked == [7]

    bad = notify.TelegramNotifier(
        "1:T",
        "42",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda r: httpx.Response(
                    403, json={"ok": False, "description": "Forbidden: bot was blocked"}
                )
            )
        ),
    )
    res = weekly.deliver(data(), "# md", 8, bad, marked.append)
    assert res["sent"] is False and "blocked" in res["error"] and marked == [7]


# ---------------------------------------------------------------- risk acceptances (PROJ-26)

TODAY = END.date()
INV = Inventory.load(fx.INVENTORY)


def case(cve, host, prio, days, synthetic=True, **now):
    """The digest's case for an acceptance that ends `days` after today; `now` are facts that differ
    from the decision. None if the digest does not list it."""
    r = row(cve, host, prio, cvss=9.8)
    facts = explain.facts_now(r, INV, cve, host, {"analyses": [], "events": []})
    decision = {
        "id": 7,
        "reason": "risk_accepted",
        "actor": "Erika Example",
        "valid_until": TODAY + timedelta(days=days),
        "created_at": END - timedelta(days=60),
        "rationale": {
            "risk": "Secret risk text",
            "synthetic": synthetic,
            "basis": {
                "cvss": 9.8,
                "kev": False,
                "final_priority": prio,
                "host_hash": facts["host_hash"],
            },
        },
    }
    return weekly.acceptance_case(r, decision, {**facts, **now}, TODAY)


def section(md):
    """The new section as text, up to the next heading."""
    start = md.index("## Risk acceptances to decide again")
    return md[start : md.index("## Open now")]


def four_cases():
    return [
        case("CVE-2026-1002", "pay-gw-01", "P1", 119, kev=True),
        case("CVE-2026-1001", "web-ob-01", "P1", -3),
        case("CVE-2026-1013", "virt-vc-01", "P2", 0),
        case("CVE-2026-1005", "fw-edge-01", "P1", 14),
    ]


def nvd(cve):
    return f"[{cve}](https://nvd.nist.gov/vuln/detail/{cve})"


def test_acceptances_section():
    md = weekly.render(data(acceptances=four_cases()))
    demo = "(synthetic demo decision)"
    assert section(md) == (
        "## Risk acceptances to decide again · 4\n\n"
        "| Host | CVE | Priority now | State | Valid until | What changed |\n"
        "|---|---|---|---|---|---|\n"
        f"| pay-gw-01 | {nvd('CVE-2026-1002')} | P1 | no longer valid | 2027-03-29 | KEV added {demo} |\n"
        f"| web-ob-01 | {nvd('CVE-2026-1001')} | P1 | ended 3 days ago | 2026-11-27 | – {demo} |\n"
        f"| virt-vc-01 | {nvd('CVE-2026-1013')} | P2 | ends today | 2026-11-30 | – {demo} |\n"
        f"| fw-edge-01 | {nvd('CVE-2026-1005')} | P1 | ends in 14 days | 2026-12-14 | – {demo} |\n"
        "\n"
        "Renew with cve-decide accept, or end it with cve-decide revoke; "
        "see docs/cve-triage/decisions.md. Listed every week until then.\n\n"
    )
    # nothing else in the file changes
    assert md.replace(section(md), "") == weekly.render(data())


def test_acceptances_order_inside_a_state():
    """No longer valid, ended, ends soon; then end date, host, CVE, whatever order they come in."""
    want = [
        case("CVE-2026-9", "web-ob-01", "P3", 100, kev=True),
        case("CVE-2026-1", "app-01", "P1", 200, kev=True),
        case("CVE-2026-1", "web-ob-01", "P1", -9),
        case("CVE-2026-2", "web-ob-01", "P1", -1),
        case("CVE-2026-8", "dc-ad-01", "P2", 3),
        case("CVE-2026-1", "web-ob-01", "P1", 3),
        case("CVE-2026-2", "web-ob-01", "P1", 3),
    ]
    for given in (want, want[::-1]):
        lines = section(weekly.render(data(acceptances=given))).splitlines()[4:11]
        assert [tuple(x.split(" | ")[:2]) for x in lines] == [
            (f"| {c['host_id']}", nvd(c["cve_id"])) for c in want
        ]


@pytest.mark.parametrize(
    ("days", "state", "text"),
    [
        (-2, "expired", "ended 2 days ago"),
        (-1, "expired", "ended 1 day ago"),
        (0, "ends_soon", "ends today"),
        (1, "ends_soon", "ends in 1 day"),
        (2, "ends_soon", "ends in 2 days"),
        (14, "ends_soon", "ends in 14 days"),
    ],
)
def test_acceptance_window_and_plural(days, state, text):
    c = case("CVE-2026-1001", "web-ob-01", "P1", days)
    assert c["state"] == state
    until = (TODAY + timedelta(days=days)).isoformat()
    assert f"| {text} | {until} |" in weekly.render(data(acceptances=[c]))


def test_acceptance_with_15_days_left_is_not_listed():
    assert case("CVE-2026-1001", "web-ob-01", "P1", 15) is None
    # but it is if it lost its basis
    c = case("CVE-2026-1001", "web-ob-01", "P1", 15, kev=True)
    assert c["state"] == "invalidated"


def test_acceptance_that_ended_and_changed_is_one_row():
    c = case(
        "CVE-2026-1001", "web-ob-01", "P1", -1, synthetic=False, kev=True, cvss=9.9
    )
    md = section(weekly.render(data(acceptances=[c])))
    assert "decide again · 1\n" in md
    assert "| ended 1 day ago | 2026-11-29 | KEV added, CVSS raised |\n" in md
    c = case("CVE-2026-1001", "web-ob-01", "P1", -1, synthetic=False)
    assert "| 2026-11-29 | – |\n" in weekly.render(data(acceptances=[c]))


def test_acceptances_have_no_row_limit():
    many = [case(f"CVE-2026-{i}", "web-ob-01", "P1", 5) for i in range(1, 121)]
    md = section(weekly.render(data(acceptances=many)))
    assert md.count("nvd.nist.gov") == 120 and "decide again · 120\n" in md


def test_caption_and_stats_with_acceptances():
    gone, ended, today, soon = four_cases()
    before = weekly.caption(data()).split("\n")
    for cases, line, counts in (
        ([gone], "1 no longer valid", (1, 0, 0)),
        ([ended], "1 ended", (0, 1, 0)),
        ([today], "1 ends soon", (0, 0, 1)),
        ([gone, soon], "1 no longer valid · 1 ends soon", (1, 0, 1)),
        (
            [gone, ended, today, soon],
            "1 no longer valid · 1 ended · 2 end soon",
            (1, 1, 2),
        ),
    ):
        d = data(acceptances=cases)
        cap = weekly.caption(d)
        assert before[4].startswith("Deferred ")
        want = [*before[:5], f"Risk acceptances: {line}", *before[5:]]
        assert cap.split("\n") == want
        assert len(cap) <= notify.MAX_CAPTION
        st = weekly.stats(d)
        keys = ("invalidated", "expired", "ends_soon")
        assert st.pop("acceptances") == dict(zip(keys, counts))
        assert st == weekly.stats(data())


def test_without_a_case_the_digest_is_the_same():
    old, new = data(), data(acceptances=[])
    assert weekly.render(new) == weekly.render(old)
    assert weekly.caption(new) == weekly.caption(old)
    assert weekly.stats(new) == weekly.stats(old)
    assert "acceptance" not in weekly.render(old) + weekly.caption(old)
    assert "acceptances" not in weekly.stats(old)


def test_the_job_stores_the_digest_with_the_acceptances(monkeypatch, capsys):
    """main() asks for them after load(), with the inventory; nothing here needs a database."""
    import psycopg

    from cve_triage import db

    cases, saved = four_cases(), []

    def acceptances(_conn, d, inventory):
        assert d == data() and inventory.hosts
        return cases

    monkeypatch.setenv("TRIAGE_NOTIFY", "off")
    monkeypatch.setenv("CVE_INVENTORY", str(fx.INVENTORY))
    monkeypatch.delenv("WEEKLY_END", raising=False)
    monkeypatch.setattr(psycopg, "connect", lambda *a, **kw: nullcontext())
    monkeypatch.setattr(db, "require_agent_credentials", lambda: None)
    monkeypatch.setattr(db, "require_least_privilege", lambda conn: "cve_agent")
    monkeypatch.setattr(weekly, "load", lambda *a: data())
    monkeypatch.setattr(weekly, "acceptances", acceptances)
    monkeypatch.setattr(weekly, "save", lambda conn, d, md: saved.append((d, md)) or 1)
    weekly.main()
    ((d, md),) = saved
    assert d["acceptances"] == cases and "decide again · 4\n" in md
    assert '"ends_soon": 2' in capsys.readouterr().out


def test_no_name_and_no_free_text_of_a_decision():
    d = data(acceptances=four_cases())
    for text in (weekly.render(d), weekly.caption(d), str(d["acceptances"])):
        assert "Erika" not in text and "Secret" not in text


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_weekly_against_postgres_as_cve_agent():
    from test_checkpoint_b import FakeAssessor, embed

    from cve_triage import triage
    from cve_triage.db import PostgresStore

    store = PostgresStore(DSN)
    conn = store.conn
    inv = Inventory.load(fx.INVENTORY)
    try:
        with conn.transaction(force_rollback=True):
            # one model run (3 P1 incl. one raised), one run where 2 pairs go over a cap of 1
            raise_win = lambda c: (
                {"priority": "P1"} if c.cve_id == "CVE-2026-1008" else {}
            )
            triage.run(
                store,
                inv,
                lambda s, e: iter([fx.ALL]),
                assessor=FakeAssessor(raise_win),
                embedder=embed,
                start_override="2020-01-01T00:00:00",
                end_override="2020-01-08T00:00:00",
            )
            store.mark_digest_delivered(max(store_run_ids(conn)))
            with conn.cursor() as cur:
                cur.execute("SET LOCAL ROLE cve_agent")
            now = datetime.now(UTC) + timedelta(
                minutes=1
            )  # rows carry the transaction's now()
            d = weekly.load(conn, now, days=7, open_days=30)
            st = weekly.stats(d)
            assert st["runs_ok"] >= 1 and st["alerts_delivered"] >= 1
            assert st["open"]["P1"] >= 3 and st["raised"] >= 1
            mine = {(r["cve_id"], r["host_id"]): r for r in d["open"]}
            assert mine[("CVE-2026-1008", "dc-ad-01")]["final_priority"] == "P1"
            assert mine[("CVE-2026-1002", "pay-gw-01")]["kev"] is True

            md = weekly.render(d)
            wid = weekly.save(conn, d, md)
            weekly.mark_delivered(conn, wid)
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT delivered_at IS NOT NULL, stats->'open'->>'P1' FROM cve.weekly_digests "
                    "WHERE id = %s",
                    (wid,),
                )
                delivered, p1 = cur.fetchone()
                assert delivered and int(p1) == st["open"]["P1"]
            # the agent may only set delivered_at: no rewriting of what was sent, no deletes
            for sql in (
                "UPDATE cve.weekly_digests SET markdown = 'x' WHERE id = %s",
                "DELETE FROM cve.weekly_digests WHERE id = %s",
            ):
                with (
                    pytest.raises(Exception, match="permission denied"),
                    conn.transaction(),
                    conn.cursor() as cur,
                ):
                    cur.execute(sql, (wid,))
    finally:
        store.close()


def store_run_ids(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT id FROM cve.runs")
        return [r[0] for r in cur.fetchall()]
