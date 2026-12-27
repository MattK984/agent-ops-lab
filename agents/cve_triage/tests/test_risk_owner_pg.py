"""PROJ-22 in Postgres: what the agent and the risk owner may write, the check on complete acceptances,
migration 008 applied twice and after 005, and a real login through a pseudo-terminal.

Skipped unless TEST_DATABASE_URL points at a throwaway database with 001-008 applied, as a superuser (CI
does). The tests at the end need `psql`: they create their own database and drop it again. They switch the
role cve_risk_owner on with a throwaway password; afterwards it is back to NOLOGIN without a password."""

import json
import os
import pty
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import fixtures as fx
import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from test_checkpoint_b import NOW, FakeAssessor, embed, go
from test_decisions_pg import (
    AGENT,
    DSN,
    OWNER,
    RISK_OWNER,
    TOMCAT,
    become,
    decision,
    insert,
    login,
    pgstore,  # noqa: F401  (fixture)
    seed,
)
from test_reconcile import drop_host, inventory
from test_risk_owner import CONTROL, FORTIOS, FW, FW_CVE, PLANT, accept
from test_trust_pg import approval

from cve_triage import explain, triage
from cve_triage.db import (
    MissingMigration,
    PostgresStore,
    require_least_privilege,
    risk_owner_problems,
)
from cve_triage.matcher import Inventory

pytestmark = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
REPO = Path(__file__).resolve().parents[3]
REASONS = ("risk_accepted", "acceptance_revoked", "analysis_approved")
PAIR = {"cve_id": TOMCAT[0], "host_id": TOMCAT[1]}
BASIS = {"cvss": 7.2, "kev": False, "software": [], "rule": {}, "prompt_version": None}


def denied(conn, sql, params=None, match="permission denied"):
    with pytest.raises(psycopg.Error, match=match), conn.transaction():
        conn.execute(sql, params)


def recorded_by(conn, event_id):
    return conn.execute(
        "SELECT recorded_by FROM cve.finding_events WHERE id = %s", (event_id,)
    ).fetchone()[0]


@pytest.fixture
def conn(pgstore):  # noqa: F811
    become(pgstore.conn, AGENT)
    pgstore.conn.run_id = seed(pgstore)
    return pgstore.conn


# ---------------------------------------------------------------- the agent


@pytest.mark.parametrize("reason", REASONS)
def test_the_agent_cannot_write_a_decision(conn, reason):
    until = datetime(2027, 3, 1).date() if reason == "risk_accepted" else None
    with pytest.raises(psycopg.errors.InsufficientPrivilege), conn.transaction():
        decision(conn, reason, until, by=AGENT)
    for run in ({}, {"run_id": conn.run_id}):  # only the columns it may fill
        with pytest.raises(psycopg.errors.CheckViolation), conn.transaction():
            insert(conn, **PAIR, **run, event="decision", reason=reason)


def test_the_agent_cannot_become_the_risk_owner(conn):
    denied(conn, "SET ROLE cve_risk_owner")


def test_the_agent_still_writes_state_events(conn):
    for event, reason in (("retired", "not_affected"), ("reopened", "affected_again")):
        eid = insert(conn, **PAIR, run_id=conn.run_id, event=event, reason=reason)
        assert recorded_by(conn, eid) == "cve_agent"


def test_runs_write_their_events_as_before(pgstore, tmp_path):  # noqa: F811
    become(pgstore.conn, AGENT)
    assert require_least_privilege(pgstore.conn) == "cve_agent"

    def run(inv, records=(), day=1):
        return triage.run(
            pgstore,
            inv,
            lambda a, b: iter([list(records)]),
            assessor=FakeAssessor(),
            embedder=embed,
            start_override=f"2020-01-0{day}T00:00:00",
            end_override=f"2020-01-0{day + 1}T00:00:00",
        )

    run(inventory(tmp_path), fx.ALL)
    gone = run(inventory(tmp_path, drop_host("dc-ad-01")), day=2)
    back = run(inventory(tmp_path), day=3)
    rows = pgstore.conn.execute(
        "SELECT run_id, event, reason, recorded_by FROM cve.finding_events "
        "WHERE host_id = 'dc-ad-01' AND run_id >= %s ORDER BY id",
        (gone["run_id"],),
    ).fetchall()
    assert rows == [
        (gone["run_id"], "retired", "host_removed", "cve_agent"),
        (back["run_id"], "reopened", "affected_again", "cve_agent"),
    ]


def test_changed_software_is_assessed_once_in_postgres(pgstore, tmp_path):  # noqa: F811
    """The stored CPE names come back from cve.analyses the way reconcile needs them."""
    from test_software_changed import NEW, tomcat_update

    become(pgstore.conn, AGENT)
    updated = inventory(tmp_path, tomcat_update, name="updated.yaml")
    go(pgstore, inventory(tmp_path), [fx.TOMCAT], FakeAssessor())
    first, second = (go(pgstore, updated, [], FakeAssessor()) for _ in range(2))
    assert first["reconcile"]["software_changed"] == 1
    assert first["stored_analyses"] == 1
    assert second["reconcile"]["software_changed"] == 0
    assert second["stored_analyses"] == 0
    analysis = pgstore.pair_state(*TOMCAT)["analysis_id"]
    assert pgstore.analysis_record(analysis)["cpes"] == [NEW]


# ---------------------------------------------------------------- the risk owner


def test_the_risk_owner_writes_all_three_reasons(conn):
    ids = [
        decision(conn),
        decision(conn, "acceptance_revoked", None),
        approval(conn, 1),
    ]
    assert [recorded_by(conn, i) for i in ids] == ["cve_risk_owner"] * 3


def test_the_risk_owner_writes_nothing_else(conn):
    eid = decision(conn)
    become(conn, RISK_OWNER)
    for event, reason in (("retired", "not_affected"), ("reopened", "affected_again")):
        for run in ({}, {"run_id": conn.run_id}):
            with pytest.raises(psycopg.Error), conn.transaction():
                insert(conn, **PAIR, **run, event=event, reason=reason)
    for column, value in (
        ("recorded_by", "someone"),
        ("created_at", NOW),
        ("id", 10**9),
        ("run_id", conn.run_id),
    ):
        with (
            pytest.raises(psycopg.errors.InsufficientPrivilege),
            conn.transaction(),
        ):
            decision(conn, **{column: value})
    denied(conn, "UPDATE cve.finding_events SET actor = 'x' WHERE id = %s", (eid,))
    denied(conn, "DELETE FROM cve.finding_events WHERE id = %s", (eid,))
    denied(conn, "TRUNCATE cve.finding_events")
    denied(conn, "SELECT 1 FROM cve.notifications")
    denied(
        conn, "INSERT INTO cve.runs (window_start, window_end) VALUES (now(), now())"
    )
    denied(conn, "UPDATE cve.cves SET kev_added = NULL")


def test_set_role_does_not_hide_the_owner(conn):
    become(conn, OWNER)
    owner = conn.execute("SELECT session_user::text").fetchone()[0]
    conn.execute("SET LOCAL ROLE cve_risk_owner")
    eid = insert(
        conn,
        **PAIR,
        event="decision",
        reason="acceptance_revoked",
        actor="x",
        rationale="{}",
    )
    assert recorded_by(conn, eid) == owner
    assert risk_owner_problems(conn)[1] == ["session_user and current_user differ"]


@pytest.mark.parametrize(
    "rationale,stored",
    [
        ({}, False),
        ({"basis": BASIS}, False),
        ({"control": None, "no_control_reason": None, "basis": BASIS}, False),
        ({"control": "x", "no_control_reason": "y", "basis": BASIS}, False),
        ({"control": " ", "basis": BASIS}, False),
        ({"control": "x"}, False),
        ({"control": "x", "basis": BASIS}, True),
        ({"no_control_reason": "y", "basis": BASIS}, True),
        ({"control": "x", "no_control_reason": None, "basis": BASIS}, True),
        *(
            (
                {
                    "control": "x",
                    "basis": {k: v for k, v in BASIS.items() if k != gone},
                },
                False,
            )
            for gone in BASIS
        ),
    ],
)
def test_only_complete_acceptances_are_stored(conn, rationale, stored):
    if stored:
        assert decision(conn, rationale=json.dumps(rationale)) > 0
        return
    with (
        pytest.raises(psycopg.Error, match="finding_events_acceptance_complete"),
        conn.transaction(),
    ):
        decision(conn, rationale=json.dumps(rationale))


def test_rights_of_the_risk_owner(conn):
    with login(conn, RISK_OWNER):
        assert risk_owner_problems(conn) == ("cve_risk_owner", [])
    with login(conn, OWNER):
        assert "superuser" in risk_owner_problems(conn)[1]


@pytest.mark.parametrize(
    "change,problem",
    [
        (
            "GRANT INSERT (run_id) ON cve.finding_events TO cve_risk_owner",
            "INSERT on cve.finding_events.run_id",
        ),
        (
            "GRANT INSERT (recorded_by) ON cve.finding_events TO cve_risk_owner",
            "INSERT on cve.finding_events.recorded_by",
        ),
        ("GRANT UPDATE ON cve.cves TO cve_risk_owner", "UPDATE on cve.cves"),
        (
            "GRANT UPDATE (delivered_at) ON cve.digests TO cve_risk_owner",
            "UPDATE on cve.digests",
        ),
        ("GRANT DELETE ON cve.runs TO cve_risk_owner", "DELETE on cve.runs"),
        ("GRANT TRUNCATE ON cve.runs TO cve_risk_owner", "TRUNCATE on cve.runs"),
        ("GRANT CREATE ON SCHEMA cve TO cve_risk_owner", "create_on_schema"),
        (
            "ALTER TABLE cve.finding_events DISABLE TRIGGER finding_events_append_only",
            "trigger finding_events_append_only on cve.finding_events missing or disabled",
        ),
    ],
)
def test_a_risk_owner_with_more_rights_is_refused(conn, change, problem):
    become(conn, OWNER)
    conn.execute(change)
    become(conn, RISK_OWNER)
    assert risk_owner_problems(conn)[1] == [problem]


# ---------------------------------------------------------------- an own database


DB = "cve_risk_owner_test"
OWN = make_conninfo(DSN or "", dbname=DB)
PASSWORD = "throwaway-for-one-test"


def apply(*names, dsn=OWN):
    migrations = sorted((REPO / "db/migrations").glob("*.sql"))
    for name in names:
        (path,) = [
            f
            for f in [REPO / "db/init/001_cve_memory.sql", *migrations]
            if f.name.startswith(name)
        ]
        variables = ["-v", "agent_user=cve_agent"]
        if name == "002":  # sets the agent's password too: the one CI uses
            variables += ["-v", "agent_pw=ci-only-throwaway"]
        subprocess.run(
            ["psql", dsn, "-X", "-q", "-1", "-v", "ON_ERROR_STOP=1"]
            + [*variables, "-f", str(path)],
            check=True,
            capture_output=True,
        )


@pytest.fixture
def own():
    """A database that stops at 007, and the role as 008 creates it afterwards."""
    with psycopg.connect(DSN, autocommit=True) as admin:
        admin.execute(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
        admin.execute(f"CREATE DATABASE {DB}")
        try:
            apply("001", "002", "003", "004", "005", "006", "007")
            yield admin
        finally:
            admin.execute(f"DROP DATABASE {DB} WITH (FORCE)")
            admin.execute("ALTER ROLE cve_risk_owner NOLOGIN PASSWORD NULL")


def agent_check():
    with psycopg.connect(OWN, autocommit=True) as c:
        c.execute("SET SESSION AUTHORIZATION cve_agent")
        return require_least_privilege(c)


def test_migration_twice_old_decisions_and_005_again(own):
    with pytest.raises(
        SystemExit, match=r"no column recorded_by: apply .*008_risk_owner"
    ):
        agent_check()
    store = PostgresStore(OWN)
    try:
        seed(store)
        old = insert(  # as the old decide wrote it
            store.conn,
            **PAIR,
            event="decision",
            reason="risk_accepted",
            actor="x",
            rationale='{"basis": {}}',
            valid_until=datetime(2027, 3, 1).date(),
        )
        apply("008")
        apply("008")
        assert recorded_by(store.conn, old) is None
        assert agent_check() == "cve_agent"
        login_right = (
            "SELECT rolcanlogin, rolpassword FROM pg_authid WHERE rolname = %s"
        )
        assert own.execute(login_right, ("cve_risk_owner",)).fetchone() == (False, None)
        apply("005")
        with pytest.raises(SystemExit, match=r"finding_events\.actor.*008_risk_owner"):
            agent_check()
        apply("008")
        assert agent_check() == "cve_agent"
        assert store.current_decision(*TOMCAT)["recorded_by"] is None
        assert recorded_by(store.conn, old) is None
    finally:
        store.close()


def test_start_check_on_a_database_before_006(own):
    own.execute(f"DROP DATABASE {DB} WITH (FORCE)")
    own.execute(f"CREATE DATABASE {DB}")
    apply("001", "002", "003", "004", "005")
    with pytest.raises(
        SystemExit, match=r"no column actor and recorded_by: apply .*008"
    ):
        agent_check()


def decide_on_a_terminal(argv, password=PASSWORD, env=None):
    """`python -m cve_triage.decide` with a pseudo-terminal as its input. Returns the exit code,
    stdout, stderr, and what the terminal showed."""
    where = conninfo_to_dict(OWN)
    master, slave = pty.openpty()
    clean = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    clean.pop("DATABASE_URL", None)
    p = subprocess.Popen(
        [sys.executable, "-m", "cve_triage.decide", *argv],
        stdin=slave,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,  # no /dev/tty: getpass uses the terminal on stdin
        env={
            **clean,
            "PGHOST": str(where.get("host", "localhost")),
            "PGPORT": str(where.get("port", 5432)),
            "PGDATABASE": DB,
            "CVE_INVENTORY": str(PLANT),
            **(env or {}),
        },
    )
    try:
        assert p.stderr is not None
        seen = b""
        while not seen.endswith(b"Password for cve_risk_owner: "):
            char = p.stderr.read(1)
            if not char:
                break
            seen += char
        else:
            os.write(master, password.encode() + b"\n")
        out, err = p.communicate(timeout=60)
        os.set_blocking(master, False)
        try:
            screen = os.read(master, 10000).decode()
        except OSError:
            screen = ""
    finally:
        p.kill()
        os.close(master)
        os.close(slave)
    text = (seen + err).decode()
    for shown in (out.decode(), text, screen):
        assert password not in shown and "Traceback" not in shown
    return p.returncode, out.decode(), text


PROMPT = "Password for cve_risk_owner: \n"


def test_a_real_login_from_the_prompt_to_explain(own, capsys):
    argv = accept("--control", "1")
    docs = "(docs/cve-triage/decisions.md)"
    wrong = (
        "refusing: wrong password for cve_risk_owner, or the role is not switched on yet "
        f"{docs}\n"
    )
    # never switched on: Postgres gives the answer of a wrong password
    assert decide_on_a_terminal(argv) == (2, "", PROMPT + wrong)
    own.execute(f"ALTER ROLE cve_risk_owner LOGIN PASSWORD '{PASSWORD}'")
    # switched on, but this database stops at 007
    assert decide_on_a_terminal(argv) == (
        2,
        "",
        f"{PROMPT}refusing: apply db/migrations/008_risk_owner.sql to this database ({DB})\n",
    )
    apply("008")
    assert decide_on_a_terminal(argv, password="not-it") == (2, "", PROMPT + wrong)
    own.execute("ALTER ROLE cve_risk_owner NOLOGIN")
    assert decide_on_a_terminal(argv) == (
        2,
        "",
        f"{PROMPT}refusing: the role cve_risk_owner is not switched on {docs}\n",
    )
    own.execute("ALTER ROLE cve_risk_owner LOGIN")

    store, plant = PostgresStore(OWN), Inventory.load(PLANT)
    try:
        store.conn.execute("SET SESSION AUTHORIZATION cve_agent")
        go(store, plant, [FW_CVE], FakeAssessor())
        rc, out, err = decide_on_a_terminal([*argv, "--dry-run"])
        assert (rc, err) == (0, PROMPT) and json.loads(out)["dry_run"] is True
        assert store.current_decision(*FW) is None
        rc, out, err = decide_on_a_terminal(argv)
        assert (rc, err) == (0, PROMPT)
        capsys.readouterr()
        assert explain.main([*FW, "--json"], store=store, inventory=plant) == 0
        r = json.loads(capsys.readouterr().out)
    finally:
        store.close()
    decided = {f["name"]: f["value"] for f in r["decision"]["facts"]}
    assert decided["Login"] == "cve_risk_owner"
    assert decided["Compensating control"] == CONTROL
    assert {f["source"] for f in r["facts_at_decision"]} == {
        f"cve.finding_events#{out.strip()}"
    }
    assert [f["value"] for f in r["facts_at_decision"]] == [
        7.2,
        "no",
        FORTIOS,
        (
            "rules-v1: P2, CVSS 7.2 >= 7.0 on a internet-facing host "
            "(zone=dmz, criticality=critical)"
        ),
        "P2",
        "passed",
        "fake-model",
        "assess-ot-v2",
        1,
    ]
    assert r["acceptance_status"] == "valid" and len(r["validity_checks"]) == 8


def test_missing_migration_names_the_database(own):
    with psycopg.connect(OWN, autocommit=True) as c:
        c.execute("SET SESSION AUTHORIZATION cve_risk_owner")
        with pytest.raises(MissingMigration, match=DB):
            risk_owner_problems(c)
