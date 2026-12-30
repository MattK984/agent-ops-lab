"""Decision events in Postgres (PROJ-8, migration 006), as the logins that
write them: cve_agent the runs, cve_risk_owner the decisions (migration 008, test_risk_owner_pg.py).

Skipped unless TEST_DATABASE_URL points at a throwaway database with 001-008 applied (CI does).
Every test runs inside a rolled-back transaction.
"""

import json
import os
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta

import fixtures as fx
import pytest
from test_checkpoint_b import NOW, FakeAssessor, embed

from cve_triage import decide, explain, triage, weekly
from cve_triage.matcher import Inventory

DSN = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
TOMCAT = ("CVE-2026-1001", "web-ob-01")
CPE = "cpe:2.3:a:apache:tomcat:9.0.80:*:*:*:*:*:*:*"
TODAY = datetime.now(UTC).date()
RATIONALE = json.dumps(
    {
        "options": ["a"],
        "risk": "r",
        "note": None,
        "synthetic": True,
        "control": "c",
        "basis": {
            "cvss": 9.8,
            "kev": False,
            "software": [],
            "rule": {},
            "prompt_version": None,
        },
    }
)
OWNER, AGENT, RISK_OWNER = "DEFAULT", "cve_agent", "cve_risk_owner"


@pytest.fixture
def pgstore():
    from cve_triage.db import PostgresStore

    store = PostgresStore(DSN)
    try:
        with store.conn.transaction(force_rollback=True):
            yield store
    finally:
        store.close()


def become(conn, login):
    """SET ROLE would leave session_user, and so recorded_by, on the owner."""
    conn.execute(f"SET LOCAL SESSION AUTHORIZATION {login}")


def as_agent(conn):
    become(conn, AGENT)


@contextmanager
def login(conn, name):
    """Another login for a few statements. After an error the savepoint of the caller restores it."""
    before = conn.execute("SELECT session_user::text").fetchone()[0]
    become(conn, name)
    yield
    become(conn, f'"{before}"')


def seed(store):
    """One run, the Tomcat CVE and one analysis of TOMCAT; returns the run id."""
    from cve_triage.normalize import normalize

    run_id = store.start_run(NOW, NOW)
    store.save_cves([(normalize(fx.TOMCAT), fx.TOMCAT)])
    with store.conn.cursor() as cur:
        cur.execute(
            """INSERT INTO cve.analyses (run_id, cve_id, host_id, rule_priority, final_priority,
                   rationale, guard_result, evidence)
               VALUES (%s, %s, %s, 'P1', 'P1', 'x', 'passed', %s)""",
            (run_id, *TOMCAT, json.dumps({"route": "llm", "cpes": [CPE]})),
        )
    return run_id


def insert(conn, **cols):
    names = ", ".join(cols)
    marks = ", ".join(["%s"] * len(cols))
    with conn.cursor() as cur:
        cur.execute(
            f"INSERT INTO cve.finding_events ({names}) VALUES ({marks}) RETURNING id",
            tuple(cols.values()),
        )
        return cur.fetchone()[0]


def decision(
    conn, reason="risk_accepted", until=date(2027, 3, 1), by=RISK_OWNER, **over
):
    cols = {
        "cve_id": TOMCAT[0],
        "host_id": TOMCAT[1],
        "event": "decision",
        "reason": reason,
        "actor": "demo: risk owner",
        "rationale": RATIONALE,
        "valid_until": until,
        **over,
    }
    with login(conn, by):
        return insert(conn, **cols)


def status(conn):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT status FROM cve.current_findings WHERE cve_id = %s AND host_id = %s",
            TOMCAT,
        )
        return cur.fetchone()[0]


def test_risk_owner_can_insert_a_decision_but_nobody_can_change_it(pgstore):
    conn = pgstore.conn
    as_agent(conn)
    seed(pgstore)
    eid = decision(conn)
    with conn.cursor() as cur:
        cur.execute(
            "SELECT run_id, event, reason, actor, valid_until FROM cve.finding_events WHERE id = %s",
            (eid,),
        )
        assert cur.fetchone() == (
            None,
            "decision",
            "risk_accepted",
            "demo: risk owner",
            date(2027, 3, 1),
        )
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


@pytest.mark.parametrize(
    "case",
    [
        "decision_with_run",
        "state_event_with_actor",
        "accept_without_until",
        "decision_reason_on_state",
    ],
)
def test_kind_shape_rejects_malformed_events(pgstore, case):
    """The first two as the owner: no other login may insert these columns together."""
    conn = pgstore.conn
    as_agent(conn)
    run_id = seed(pgstore)
    state = {
        "run_id": run_id,
        "cve_id": TOMCAT[0],
        "host_id": TOMCAT[1],
        "event": "retired",
    }
    with (
        pytest.raises(Exception, match="finding_events_kind_shape"),
        conn.transaction(),
    ):
        if case == "decision_with_run":
            decision(conn, by=OWNER, run_id=run_id)
        elif case == "state_event_with_actor":
            become(conn, OWNER)
            insert(conn, **state, reason="not_affected", actor="someone")
        elif case == "accept_without_until":
            decision(conn, until=None)
        else:
            insert(conn, **state, reason="acceptance_revoked")


def test_kind_shape_accepts_well_formed_events(pgstore):
    conn = pgstore.conn
    as_agent(conn)
    run_id = seed(pgstore)
    insert(
        conn,
        run_id=run_id,
        cve_id=TOMCAT[0],
        host_id=TOMCAT[1],
        event="retired",
        reason="not_affected",
    )
    decision(conn)
    decision(conn, reason="acceptance_revoked", until=None)
    with (
        pytest.raises(Exception, match="finding_events_kind_shape"),
        conn.transaction(),
    ):
        decision(conn, reason="acceptance_revoked")  # a revocation has no end date


def test_findings_as_of_ignores_decisions(pgstore):
    conn = pgstore.conn
    as_agent(conn)
    run_id = seed(pgstore)
    decision(conn)  # a decision alone leaves the open pair open
    assert status(conn) == "open"
    later = pgstore.start_run(NOW, NOW)
    insert(
        conn,
        run_id=later,
        cve_id=TOMCAT[0],
        host_id=TOMCAT[1],
        event="retired",
        reason="not_affected",
    )
    assert status(conn) == "retired"
    decision(conn, reason="acceptance_revoked", until=None)  # newer than the retirement
    assert status(conn) == "retired"
    assert run_id < later


def test_current_decisions_returns_the_latest_per_pair(pgstore):
    conn = pgstore.conn
    as_agent(conn)
    seed(pgstore)
    decision(conn)
    last = decision(conn, reason="acceptance_revoked", until=None)
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, reason FROM cve.current_decisions WHERE cve_id = %s",
            (TOMCAT[0],),
        )
        assert cur.fetchall() == [(last, "acceptance_revoked")]
    assert pgstore.current_decision(*TOMCAT)["id"] == last


def test_least_privilege_of_the_agent(pgstore):
    from cve_triage.db import require_least_privilege

    conn = pgstore.conn
    with pytest.raises(SystemExit):  # the test DSN is the owner
        require_least_privilege(conn)
    with conn.transaction(force_rollback=True):
        as_agent(conn)
        assert require_least_privilege(conn) == "cve_agent"


def test_decide_and_explain_against_postgres(pgstore, capsys):
    """Both CLIs end to end on PostgresStore: accept and revoke as cve_risk_owner, explain as
    cve_agent."""
    conn = pgstore.conn
    as_agent(conn)
    inv = Inventory.load(fx.INVENTORY)
    seed(pgstore)
    until = (TODAY + timedelta(days=30)).isoformat()
    accept = [
        "accept",
        "--cve",
        TOMCAT[0],
        "--host",
        TOMCAT[1],
        "--by",
        "demo: risk owner",
    ]
    accept += [
        "--until",
        until,
        "--risk",
        "Behind the WAF.",
        "--option",
        "Patch now",
        "--control",
        "1",
        "--synthetic",
    ]
    with login(conn, RISK_OWNER):
        assert decide.main(accept, store=pgstore, inventory=inv) == 0
    eid = int(capsys.readouterr().out)
    state = pgstore.pair_state(*TOMCAT)
    e = pgstore.current_decision(*TOMCAT)
    assert e["id"] == eid and e["valid_until"] == date.fromisoformat(until)
    assert e["rationale"]["basis"]["analysis_id"] == state["analysis_id"]
    assert (
        e["rationale"]["basis"]["cvss"] == 9.8
        and e["rationale"]["basis"]["kev"] is False
    )
    assert explain.main([*TOMCAT, "--json"], store=pgstore, inventory=inv) == 0
    r = json.loads(capsys.readouterr().out)
    assert r["answer"] == {
        "text": f"Open: risk accepted by demo: risk owner until {until} (valid)",
        "source": f"cve.finding_events#{eid}",
    }
    assert [h["kind"] for h in r["history"]] == ["analysis", "decision"]
    revoke = [
        "revoke",
        "--cve",
        TOMCAT[0],
        "--host",
        TOMCAT[1],
        "--by",
        "demo: ciso",
        "--note",
        "Patched.",
    ]
    with login(conn, RISK_OWNER):
        assert decide.main(revoke, store=pgstore, inventory=inv) == 0
    capsys.readouterr()
    assert explain.main(list(TOMCAT), store=pgstore, inventory=inv) == 0
    assert "Open: acceptance revoked by demo: ciso on " in capsys.readouterr().out
    assert status(conn) == "open"


def test_weekly_digest_ignores_decisions(pgstore):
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
    week_end = datetime.now(UTC) + timedelta(
        minutes=1
    )  # rows carry the transaction's now()
    before = weekly.load(conn, week_end)
    decision(conn)
    decision(conn, reason="acceptance_revoked", until=None)
    after = weekly.load(conn, week_end)
    assert "decision" not in after["events"]
    assert weekly.stats(after) == weekly.stats(before)
    assert weekly.render(after) == weekly.render(before)
    # the fingerprint and reconcile reads see no change either
    assert pgstore.latest_fingerprints([TOMCAT]) and pgstore.findings_for_reconcile()
    mine = [
        p
        for p in pgstore.findings_for_reconcile()
        if (p["cve_id"], p["host_id"]) == TOMCAT
    ]
    assert mine[0]["pending"] is False and mine[0]["status"] == "open"
