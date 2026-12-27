"""Trust tiers and approvals in Postgres (PROJ-9, migration 007), with the logins of the PROJ-8 tests.

Skipped unless TEST_DATABASE_URL points at a throwaway database with 001-008 applied (CI does).
Every test runs inside a rolled-back transaction.
"""

import json
from datetime import UTC, datetime, timedelta

import fixtures as fx
import pytest
from test_checkpoint_b import NOW, FakeAssessor, embed
from test_decisions_pg import (
    AGENT,
    DSN,
    OWNER,
    RISK_OWNER,
    TOMCAT,
    as_agent,
    become,
    decision,
    insert,
    login,
    pgstore,  # noqa: F401  (fixture)
    seed,
)

from cve_triage import decide, explain, triage, weekly
from cve_triage.matcher import Inventory
from cve_triage.trust import APPROVED_FIRST, SIMILARITY, TIERS

pytestmark = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")


def analysis_id(conn, run_id, model="test"):
    """One more analysis of TOMCAT in `run_id`; returns its id."""
    with conn.cursor() as cur:
        cur.execute(
            """INSERT INTO cve.analyses (run_id, cve_id, host_id, rule_priority, final_priority,
                   rationale, guard_result, evidence, model)
               VALUES (%s, %s, %s, 'P1', 'P1', 'x', 'passed', '{"route": "llm"}', %s)
               RETURNING id""",
            (run_id, *TOMCAT, model),
        )
        return cur.fetchone()[0]


def approval(conn, aid, by=RISK_OWNER, **over):
    cols = {
        "cve_id": TOMCAT[0],
        "host_id": TOMCAT[1],
        "event": "decision",
        "reason": "analysis_approved",
        "actor": "demo: analyst",
        "rationale": json.dumps({"analysis_id": aid, "note": None, "synthetic": True}),
        "valid_until": None,
        **over,
    }
    with login(conn, by):
        return insert(conn, **cols)


def tiers(conn):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT analysis_id, tier, approval_event_id FROM cve.analysis_tiers"
        )
        return {a: (t, e) for a, t, e in cur.fetchall()}


def test_risk_owner_can_insert_an_approval_but_nobody_can_change_it(pgstore):  # noqa: F811
    conn = pgstore.conn
    as_agent(conn)
    run_id = seed(pgstore)
    aid = analysis_id(conn, run_id)
    eid = approval(conn, aid)
    for name in (AGENT, RISK_OWNER):
        become(conn, name)
        for sql in (
            "UPDATE cve.finding_events SET actor = 'someone else' WHERE id = %s",
            "DELETE FROM cve.finding_events WHERE id = %s",
        ):
            with (
                pytest.raises(Exception, match="permission denied"),
                conn.transaction(),
                conn.cursor() as cur,
            ):
                cur.execute(sql, (eid,))


@pytest.mark.parametrize("case", ["with_run", "with_until", "without_analysis_id"])
def test_kind_shape_rejects_malformed_approvals(pgstore, case):  # noqa: F811
    conn = pgstore.conn
    as_agent(conn)
    run_id = seed(pgstore)
    aid = analysis_id(conn, run_id)
    over = {
        "with_run": {"run_id": run_id, "by": OWNER},  # only the owner may name it
        "with_until": {"valid_until": datetime(2027, 1, 1).date()},
        "without_analysis_id": {"rationale": json.dumps({"note": "no id"})},
    }[case]
    with (
        pytest.raises(Exception, match="finding_events_kind_shape"),
        conn.transaction(),
    ):
        approval(conn, aid, **over)


def test_unknown_reason_is_still_refused(pgstore):  # noqa: F811
    conn = pgstore.conn
    as_agent(conn)
    seed(pgstore)
    with (
        pytest.raises(Exception, match="finding_events_(reason_kind|kind_shape)"),
        conn.transaction(),
    ):
        decision(conn, reason="analysis_rejected", until=None)


def test_current_decisions_keeps_the_acceptance_behind_a_newer_approval(pgstore):  # noqa: F811
    conn = pgstore.conn
    as_agent(conn)
    run_id = seed(pgstore)
    accepted = decision(conn)
    approval(conn, analysis_id(conn, run_id))
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, reason FROM cve.current_decisions WHERE cve_id = %s",
            (TOMCAT[0],),
        )
        assert cur.fetchall() == [(accepted, "risk_accepted")]
    assert pgstore.current_decision(*TOMCAT)["id"] == accepted


def test_analysis_tiers_gives_all_three_tiers(pgstore):  # noqa: F811
    conn = pgstore.conn
    as_agent(conn)
    run_id = seed(pgstore)  # model NULL: unconfirmed
    source = analysis_id(conn, run_id, model="rule-only")
    unconfirmed = analysis_id(conn, run_id, model="anthropic:m")
    approved = analysis_id(conn, run_id, model="anthropic:m")
    eid = approval(conn, approved)
    t = tiers(conn)
    assert t[source] == ("source", None)
    assert t[unconfirmed] == ("unconfirmed", None)
    assert t[approved] == ("approved", eid)
    rec = pgstore.analysis_record(approved)
    assert (rec["tier"], rec["approval_event_id"], rec["model"]) == (
        "approved",
        eid,
        "anthropic:m",
    )
    assert pgstore.analysis_record(-1) is None


def test_recall_filters_by_tier_before_the_limit(pgstore):  # noqa: F811
    from cve_triage.normalize import normalize

    def vec(x):
        # an unusual direction, so analyses already in the throwaway database rank below these
        v = [0.0] * 384
        v[383], v[379] = 1.0, x
        return v

    def row(run_id, host, x, model="anthropic:m", guard="passed", review=False):
        return {
            "run_id": run_id,
            "cve_id": "CVE-2026-1001",
            "host_id": host,
            "rule_priority": "P2",
            "final_priority": "P2",
            "rationale": f"{host} {x}",
            "recommended_action": None,
            "evidence": {},
            "guard_result": guard,
            "needs_review": review,
            "model": model,
            "prompt_version": "test",
            "langsmith_run_id": None,
            "embedding": vec(x),
        }

    conn = pgstore.conn
    as_agent(conn)
    run_id = pgstore.start_run(NOW, NOW)
    pgstore.save_cves([(normalize(fx.TOMCAT), fx.TOMCAT)])
    pgstore.save_analyses(
        [
            row(run_id, "h-unconfirmed-1", 0.0),
            row(run_id, "h-unconfirmed-2", 0.01),
            row(run_id, "h-rejected", 0.02, model="rule-only", guard="rejected"),
            row(run_id, "h-flagged-source", 0.03, model="rule-only", review=True),
            row(run_id, "h-source", 0.04, model="rule-only"),
            row(run_id, "h-flagged-approved", 0.05, review=True),
            row(run_id, "h-approved", 0.06),
        ]
    )
    with conn.cursor() as cur:
        cur.execute("SELECT host_id, id FROM cve.analyses WHERE run_id = %s", (run_id,))
        ids = dict(cur.fetchall())
    for host in ("h-flagged-approved", "h-approved"):
        approval(conn, ids[host], host_id=host)
    got = pgstore.recall(vec(0.0), 3, exclude_run_id=-1)
    assert [(r["host_id"], r["tier"]) for r in got] == [
        ("h-source", "source"),
        ("h-flagged-approved", "approved"),
        ("h-approved", "approved"),
    ]
    assert got[0]["analysis_id"] == ids["h-source"]
    every = pgstore.recall(vec(0.0), 4, exclude_run_id=-1, tiers=TIERS)
    assert [r["host_id"] for r in every] == [
        "h-unconfirmed-1",
        "h-unconfirmed-2",
        "h-source",
        "h-flagged-approved",
    ]
    only = pgstore.recall(vec(0.0), 2, exclude_run_id=-1, tiers=("unconfirmed",))
    assert [r["host_id"] for r in only] == ["h-unconfirmed-1", "h-unconfirmed-2"]


def test_recall_order_approved_first_looks_at_two_k(pgstore):  # noqa: F811
    """PROJ-10: the same layout as test_recall_order.window, in Postgres."""
    from cve_triage.normalize import normalize

    def vec(x):
        v = [0.0] * 384
        v[382], v[378] = 1.0, x  # another unusual direction than the PROJ-9 test
        return v

    def row(run_id, host, x, model="anthropic:m", guard="passed", review=False):
        return {
            "run_id": run_id,
            "cve_id": "CVE-2026-1001",
            "host_id": host,
            "rule_priority": "P2",
            "final_priority": "P2",
            "rationale": f"{host} {x}",
            "recommended_action": None,
            "evidence": {},
            "guard_result": guard,
            "needs_review": review,
            "model": model,
            "prompt_version": "test",
            "langsmith_run_id": None,
            "embedding": vec(x),
        }

    conn = pgstore.conn
    as_agent(conn)
    run_id = pgstore.start_run(NOW, NOW)
    pgstore.save_cves([(normalize(fx.TOMCAT), fx.TOMCAT)])
    pgstore.save_analyses(
        [
            row(run_id, "o-source-1", 0.00, model="rule-only"),
            row(run_id, "o-unconfirmed-2", 0.01),
            row(run_id, "o-source-3", 0.02, model="rule-only"),
            row(run_id, "o-approved-rejected-4", 0.03, guard="rejected"),
            row(run_id, "o-source-5", 0.04, model="rule-only"),
            row(run_id, "o-flagged-6", 0.05, review=True),
            row(run_id, "o-source-7", 0.06, model="rule-only"),
            row(run_id, "o-approved-8", 0.07),
            row(run_id, "o-approved-flagged-9", 0.08, review=True),
            row(run_id, "o-approved-10", 0.09),
        ]
    )
    with conn.cursor() as cur:
        cur.execute("SELECT host_id, id FROM cve.analyses WHERE run_id = %s", (run_id,))
        ids = dict(cur.fetchall())
    for host in (
        "o-approved-rejected-4",
        "o-approved-8",
        "o-approved-flagged-9",
        "o-approved-10",
    ):
        approval(conn, ids[host], host_id=host)

    def hosts(k=3, **kw):
        return [r["host_id"] for r in pgstore.recall(vec(0.0), k, -1, **kw)]

    assert hosts() == ["o-source-1", "o-source-3", "o-source-5"]
    assert hosts(order=SIMILARITY) == ["o-source-1", "o-source-3", "o-source-5"]
    got = pgstore.recall(vec(0.0), 3, -1, order=APPROVED_FIRST)
    assert [(r["host_id"], r["tier"]) for r in got] == [
        ("o-approved-8", "approved"),
        ("o-approved-flagged-9", "approved"),
        ("o-source-1", "source"),
    ]
    assert got[0]["analysis_id"] == ids["o-approved-8"]
    assert hosts(k=4, order=APPROVED_FIRST) == [
        "o-approved-8",
        "o-approved-flagged-9",
        "o-approved-10",
        "o-source-1",
    ]
    assert hosts(k=1, order=APPROVED_FIRST) == ["o-source-1"]
    for k in (3, 4, 5):
        got_hosts = hosts(k=k, order=APPROVED_FIRST)
        assert "o-approved-rejected-4" not in got_hosts
        assert "o-flagged-6" not in got_hosts
    assert hosts(tiers=TIERS, order=APPROVED_FIRST) == [
        "o-approved-8",
        "o-source-1",
        "o-unconfirmed-2",
    ]
    assert hosts(tiers=("source",), order=APPROVED_FIRST) == [
        "o-source-1",
        "o-source-3",
        "o-source-5",
    ]


def test_least_privilege_and_the_tier_view(pgstore):  # noqa: F811
    from cve_triage.db import require_least_privilege

    conn = pgstore.conn
    with pytest.raises(SystemExit):  # the test DSN is the owner
        require_least_privilege(conn)
    with conn.transaction(force_rollback=True):
        as_agent(conn)
        assert require_least_privilege(conn) == "cve_agent"
        with conn.cursor() as cur:
            cur.execute("SELECT has_table_privilege('cve.analysis_tiers', 'SELECT')")
            assert cur.fetchone()[0] is True


def test_approve_and_explain_against_postgres(pgstore, capsys):  # noqa: F811
    conn = pgstore.conn
    as_agent(conn)
    inv = Inventory.load(fx.INVENTORY)
    run_id = seed(pgstore)
    aid = analysis_id(conn, run_id, model="anthropic:m")
    rule_only = analysis_id(conn, run_id, model="rule-only")
    argv = ["approve", "--analysis", str(aid), "--by", "demo: analyst", "--synthetic"]
    with login(conn, RISK_OWNER):
        assert decide.main(argv, store=pgstore, inventory=inv) == 0
    eid = int(capsys.readouterr().out)
    with conn.cursor() as cur:
        cur.execute(
            "SELECT run_id, reason, rationale FROM cve.finding_events WHERE id = %s",
            (eid,),
        )
        run, reason, rationale = cur.fetchone()
    assert (run, reason, rationale["analysis_id"]) == (None, "analysis_approved", aid)
    assert rationale["basis"] == {
        "final_priority": "P1",
        "rule_priority": "P1",
        "guard_result": "passed",
        "needs_review": False,
    }
    n = len(pgstore.pair_history(*TOMCAT)["events"])
    for refused in (aid, rule_only, 10**12):
        argv = ["approve", "--analysis", str(refused), "--by", "x"]
        with login(conn, RISK_OWNER):
            assert decide.main(argv, store=pgstore, inventory=inv) == 2
    assert len(pgstore.pair_history(*TOMCAT)["events"]) == n
    capsys.readouterr()
    assert explain.main([*TOMCAT, "--json"], store=pgstore, inventory=inv) == 0
    r = json.loads(capsys.readouterr().out)
    assert r["acceptance_status"] == "none"
    assert [h.get("tier") for h in r["history"] if h["kind"] == "analysis"] == [
        "unconfirmed",
        "approved",
        "source",
    ]
    (line,) = [h for h in r["history"] if h["kind"] == "decision"]
    assert line["value"] == f"approved analysis #{aid}"
    assert line["source"] == f"cve.finding_events#{eid}"


def test_weekly_and_state_ignore_approvals(pgstore):  # noqa: F811
    conn = pgstore.conn
    inv = Inventory.load(fx.INVENTORY)
    triage.run(
        pgstore,
        inv,
        lambda s, e: iter([fx.ALL]),
        assessor=FakeAssessor(),
        embedder=embed,
        start_override="2020-01-01T00:00:00",
        end_override="2020-01-08T00:00:00",
    )
    as_agent(conn)
    week_end = datetime.now(UTC) + timedelta(minutes=1)
    pairs = [(p["cve_id"], p["host_id"]) for p in pgstore.findings_for_reconcile()]
    before = (
        weekly.load(conn, week_end),
        pgstore.findings_for_reconcile(),
        pgstore.latest_fingerprints(pairs),
        pgstore.deferred_backlog(),
        pgstore.pair_state(*TOMCAT),
    )
    state = pgstore.pair_state(*TOMCAT)
    approval(conn, state["analysis_id"])
    after = (
        weekly.load(conn, week_end),
        pgstore.findings_for_reconcile(),
        pgstore.latest_fingerprints(pairs),
        pgstore.deferred_backlog(),
        pgstore.pair_state(*TOMCAT),
    )
    assert "decision" not in after[0]["events"]
    assert weekly.stats(after[0]) == weekly.stats(before[0])
    assert weekly.render(after[0]) == weekly.render(before[0])
    assert after[1:] == before[1:]
