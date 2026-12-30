"""PROJ-28 and PROJ-29 in Postgres: migration 010, who may do what with the ledger, and `verify` and `checkpoint`
against every attack.

Skipped unless TEST_DATABASE_URL points at a throwaway database, as a superuser with `psql` on the path (CI does).
Every test has its own database, a copy of a template that is migrated once. The attacks are run by the owner with
the append-only triggers off for the attack only; `verify` logs in as cve_agent."""

import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from datetime import date
from pathlib import Path

import fixtures as fx
import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from test_checkpoint_b import FakeAssessor, go
from test_decisions_pg import DSN, insert
from test_risk_owner_pg import apply

from cve_triage import ledger
from cve_triage.db import PostgresStore, require_least_privilege
from cve_triage.matcher import Inventory

pytestmark = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
DB, UP_TO_009, UP_TO_010 = "cve_ledger_test", "cve_ledger_009", "cve_ledger_010"
OWN = make_conninfo(DSN or "", dbname=DB)
SERVER = conninfo_to_dict(DSN or "")
MISSING = (
    f"refusing: apply db/migrations/010_decision_ledger.sql to this database ({DB})\n"
)
A, B, C = (("CVE-2027-0001", h) for h in ("fw-ot-01", "hmi-01", "scada-01"))
NAME, TEXT = "Kim PRIVATE", "PRIVATE: nobody\nmay read this"
RATIONALE = {
    "risk": TEXT,
    "control": "PRIVATE control",
    "basis": {
        "cvss": 7.2,
        "kev": False,
        "software": ["x"],
        "rule": {},
        "prompt_version": None,
    },
}


@pytest.fixture(scope="module")
def templates():
    """One database with the migrations up to 009, one with 010 too."""
    names = (UP_TO_009, UP_TO_010)
    with psycopg.connect(DSN, autocommit=True) as admin:
        for name in (DB, *names):
            admin.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        try:
            admin.execute(f"CREATE DATABASE {UP_TO_009}")
            before = [f"{n:03}" for n in range(1, 10)]
            apply(*before, dsn=make_conninfo(DSN, dbname=UP_TO_009))
            admin.execute(f"CREATE DATABASE {UP_TO_010} TEMPLATE {UP_TO_009}")
            apply("010", dsn=make_conninfo(DSN, dbname=UP_TO_010))
            yield admin
        finally:
            for name in names:
                admin.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


class Estate:
    """The throwaway database, with a connection for each login."""

    def __init__(self):
        self.owner = psycopg.connect(OWN, autocommit=True)
        self.agent = self.login("cve_agent")
        self.person = self.login("cve_risk_owner")
        self.owner.execute(
            "INSERT INTO cve.cves (cve_id, raw) VALUES ('CVE-2027-0001', '{}')"
        )
        self.run = self.owner.execute(
            "INSERT INTO cve.runs (window_start, window_end) VALUES (now(), now()) RETURNING id"
        ).fetchone()[0]

    def login(self, role):
        conn = psycopg.connect(OWN, autocommit=True)
        conn.execute(f"SET SESSION AUTHORIZATION {role}")
        return conn

    def close(self):
        for conn in (self.owner, self.agent, self.person):
            conn.close()

    def state(self, pair, event="retired", conn=None):
        reason = "not_affected" if event == "retired" else "affected_again"
        return insert(
            conn or self.agent,
            run_id=self.run,
            cve_id=pair[0],
            host_id=pair[1],
            event=event,
            reason=reason,
        )

    def decide(self, pair, reason, until=None, rationale=None, conn=None):
        return insert(
            conn or self.person,
            cve_id=pair[0],
            host_id=pair[1],
            event="decision",
            reason=reason,
            actor=NAME,
            rationale=rationale or json.dumps(RATIONALE),
            valid_until=until,
        )

    def accept(self, pair, **kw):
        return self.decide(pair, "risk_accepted", until=date(2027, 3, 1), **kw)

    def revoke(self, pair):
        return self.decide(pair, "acceptance_revoked")

    def approve(self, pair):
        return self.decide(
            pair, "analysis_approved", rationale='{"analysis_id": 1, "note": "PRIVATE"}'
        )

    def story(self):
        """Events #1 to #8. Record #N is event #N+1; the first and the last event have none."""
        ids = [
            self.state(C),
            self.state(A),
            self.state(A, "reopened"),
            self.accept(A),
            self.accept(B),
            self.state(B),
            self.revoke(A),
            self.approve(A),
        ]
        assert ids == list(range(1, 9))
        assert self.recorded() == [2, 3, 4, 5, 6, 7]

    def recorded(self):
        sql = "SELECT event_id FROM cve.decision_ledger ORDER BY seq"
        return [r[0] for r in self.owner.execute(sql)]

    def attack(self, *statements):
        """As the owner: protection off, change something, protection on again."""
        tables = ("finding_events", "decision_ledger")
        for table in tables:
            for trigger in ("append_only", "no_truncate"):
                self.owner.execute(
                    f"ALTER TABLE cve.{table} DISABLE TRIGGER {table}_{trigger}"
                )
        for sql in statements:
            self.owner.execute(sql)
        for table in tables:
            for trigger in ("append_only", "no_truncate"):
                self.owner.execute(
                    f"ALTER TABLE cve.{table} ENABLE TRIGGER {table}_{trigger}"
                )

    @contextmanager
    def ledger_trigger_off(self):
        table = "ALTER TABLE cve.finding_events"
        self.owner.execute(f"{table} DISABLE TRIGGER finding_events_ledger")
        yield
        self.owner.execute(f"{table} ENABLE TRIGGER finding_events_ledger")


@contextmanager
def database(admin, template):
    admin.execute(f"CREATE DATABASE {DB} TEMPLATE {template}")
    e = Estate()
    try:
        yield e
    finally:
        e.close()
        admin.execute(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")


@pytest.fixture
def estate(templates, agent_login):
    with database(templates, UP_TO_010) as e:
        yield e


@pytest.fixture
def before_010(templates, agent_login):
    with database(templates, UP_TO_009) as e:
        yield e


@pytest.fixture
def agent_login(monkeypatch):
    """The settings compose.yaml gives the agent, for this database. 002 has set the password."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("PGHOST", str(SERVER.get("host", "localhost")))
    monkeypatch.setenv("PGPORT", str(SERVER.get("port", 5432)))
    monkeypatch.setenv("PGDATABASE", DB)
    monkeypatch.setenv("PGUSER", "cve_agent")
    monkeypatch.setenv("PGPASSWORD", "ci-only-throwaway")


@pytest.fixture
def verify(capsys):
    """Runs the command as cve_agent: exit code, stdout, stderr. Never a name or free text."""

    def run(*argv):
        capsys.readouterr()
        code = ledger.main(["verify", *argv])
        out = capsys.readouterr()
        assert "PRIVATE" not in out.out + out.err
        return code, out.out, out.err

    return run


@pytest.fixture
def broken(verify):
    """The problems of a broken ledger; [] for an intact one."""

    def run():
        code, out, err = verify()
        *problems, total = out.splitlines()
        assert err == ""
        if code == 0:
            assert out.startswith("Ledger intact: ")
            return []
        n = len(problems)
        assert (code, total) == (
            1,
            f"Ledger broken: {n} problem{'s' if n > 1 else ''}",
        )
        return problems

    return run


@pytest.fixture
def checkpoint(capsys, monkeypatch):
    """Runs `checkpoint` as cve_agent with these ledger checkpoints: exit code, stdout, lines on stderr."""

    def run(*signed):
        capsys.readouterr()
        monkeypatch.setattr("sys.stdin", io.StringIO("".join(signed)))
        code = ledger.main(["checkpoint"])
        out = capsys.readouterr()
        assert "PRIVATE" not in out.out + out.err
        return code, out.out, out.err.splitlines()

    return run


# ---------------------------------------------------------------- the command


def test_intact_as_text_and_json(estate, verify):
    assert verify() == (0, "Ledger intact: no records yet\n", "")
    estate.story()
    day, short = estate.owner.execute(
        "SELECT left(recorded_at, 10), left(hash, 12) FROM cve.decision_ledger WHERE seq = 6"
    ).fetchone()
    first = f"Ledger intact: 6 records for 2 findings, last record #6 of {day}, hash {short}"
    assert verify() == (0, f"{first}\n{ledger.LIMITS}\n", "")
    code, out, err = verify("--json")
    assert (code, err) == (0, "")
    assert json.loads(out) == {
        "status": "intact",
        "message": first,
        "problems": [],
        "records": 6,
        "findings": 2,
        "last_record": {"number": 6, "date": day, "hash": short},
        "limits": ledger.LIMITS,
    }


def test_broken_as_json(estate, verify):
    estate.story()
    estate.attack("DELETE FROM cve.decision_ledger WHERE seq = 6")
    code, out, err = verify("--json")
    assert (code, err) == (1, "")
    assert json.loads(out) == {
        "status": "broken",
        "message": "Ledger broken: 1 problem",
        "problems": ["event #7 has no record"],
    }


def test_the_real_command(estate):
    estate.story()
    command = [sys.executable, "-m", "cve_triage.ledger", "verify"]
    p = subprocess.run(command, check=False, capture_output=True, text=True)
    assert (p.returncode, p.stderr) == (0, "")
    assert p.stdout.startswith("Ledger intact: 6 records for 2 findings, ")
    estate.attack("DELETE FROM cve.finding_events WHERE id = 7")
    p = subprocess.run(command, check=False, capture_output=True, text=True)
    assert (p.returncode, p.stderr) == (1, "")
    assert p.stdout == "event #7 of record #6 is gone\nLedger broken: 1 problem\n"
    p = subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "PGPORT": "1"},
    )
    assert (p.returncode, p.stdout) == (2, "")
    assert p.stderr == (
        "refusing: the database could not be reached (OperationalError)\n"
    )


def test_a_decision_written_while_it_reads_is_no_fault(estate, broken, monkeypatch):
    estate.story()
    real, written = ledger.Record, []

    def record(*row):  # the records are read, the events are not yet
        if not written:
            written.append(estate.accept(C))
        return real(*row)

    monkeypatch.setattr(ledger, "Record", record)
    assert broken() == []
    assert estate.recorded()[-2:] == [1, written[0]]


# ---------------------------------------------------------------- could not check


def test_without_010(before_010, verify):
    """One line; the triage job starts and runs, and a decision is stored as before."""
    assert verify() == (2, "", MISSING)
    code, out, _ = verify("--json")
    assert code == 2
    assert json.loads(out) == {"status": "not checked", "message": MISSING.strip()}
    store = PostgresStore(OWN)
    try:
        store.conn.execute("SET SESSION AUTHORIZATION cve_agent")
        assert require_least_privilege(store.conn) == "cve_agent"
        s = go(store, Inventory.load(fx.INVENTORY), fx.ALL, FakeAssessor())
        assert s["stored_analyses"] > 0
    finally:
        store.close()
    assert before_010.accept(A) == 1


@pytest.mark.parametrize(
    "change",
    [
        "REVOKE SELECT ON cve.decision_ledger FROM cve_agent",
        "REVOKE SELECT ON cve.ledger_source FROM cve_agent",
        "DROP VIEW cve.ledger_source",
        "DROP TABLE cve.decision_ledger",
    ],
)
def test_half_of_010_is_not_enough(estate, verify, change):
    estate.owner.execute(change)
    assert verify() == (2, "", MISSING)


def test_002_again_needs_010_again(estate, verify):
    estate.accept(A)
    apply("002", "003", "004", "005", "006", "007", "008", "009", dsn=OWN)
    assert verify() == (2, "", MISSING)
    apply("010", dsn=OWN)
    assert verify()[0] == 0


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ("GRANT DELETE ON cve.runs TO cve_agent", "DELETE on cve.runs"),
        (
            "ALTER TABLE cve.analyses DISABLE TRIGGER analyses_append_only",
            "trigger analyses_append_only on cve.analyses missing or disabled",
        ),
    ],
)
def test_a_login_with_too_many_rights_is_refused(estate, verify, change, problem):
    estate.owner.execute(change)
    code, out, err = verify()
    assert (code, out, err.count("\n")) == (2, "", 1)
    assert err.startswith(
        f"refusing to start: role 'cve_agent' breaks least privilege ({problem})."
    )


def test_a_right_that_010_does_not_give(estate, verify):
    estate.owner.execute("REVOKE SELECT ON cve.finding_events FROM cve_agent")
    line = "refusing: the database could not be read (permission denied for table finding_events)\n"
    assert verify() == (2, "", line)


# ---------------------------------------------------------------- the attacks

HASH = """encode(sha256(convert_to(concat_ws(E'\\n', 'ledger-v1', seq, event_id, recorded_at, prev_hash,
          content), 'UTF8')), 'hex')"""
FORGED = (
    """
WITH r AS (SELECT {seq}::bigint AS seq, 999::bigint AS event_id, '{{"id": 999}}' AS content,
                  '2027-01-01T00:00:00.000000Z' AS recorded_at, hash AS prev_hash
             FROM cve.decision_ledger WHERE seq = {seq} - 1)
INSERT INTO cve.decision_ledger (seq, event_id, content, recorded_at, prev_hash, hash)
SELECT r.*, """
    + f"{HASH} FROM r"
)
MOVE = "UPDATE cve.decision_ledger SET seq = {} WHERE seq {}"
OTHER_TIME = (
    "UPDATE cve.decision_ledger SET recorded_at = '2027-01-01T00:00:00.000000Z' "
)
CUT = "DELETE FROM cve.decision_ledger WHERE seq = 6"

ATTACKS = {
    "content of a record": (
        [
            "UPDATE cve.decision_ledger SET content = replace(content, 'Kim', 'Tom') WHERE seq = 3"
        ],
        ["record #3 was changed", "event #4 is not what record #3 says"],
    ),
    "time of a record": ([OTHER_TIME + "WHERE seq = 3"], ["record #3 was changed"]),
    "event": (
        ["UPDATE cve.finding_events SET valid_until = '2027-12-31' WHERE id = 4"],
        ["event #4 is not what record #3 says"],
    ),
    "state event": (
        ["UPDATE cve.finding_events SET detail = '{\"x\": 1}' WHERE id = 6"],
        ["event #6 is not what record #5 says"],
    ),
    "record in the middle deleted": (
        ["DELETE FROM cve.decision_ledger WHERE seq = 3"],
        ["record #3 missing", "event #4 has no record"],
    ),
    "first record deleted": (
        ["DELETE FROM cve.decision_ledger WHERE seq = 1"],
        ["record #1 missing", "event #2 has no record"],
    ),
    "three records deleted": (
        ["DELETE FROM cve.decision_ledger WHERE seq BETWEEN 3 AND 5"],
        [
            "records #3 to #5 missing",
            "event #4 has no record",
            "event #5 has no record",
            "event #6 has no record",
        ],
    ),
    "all records deleted": (
        ["TRUNCATE cve.decision_ledger"],
        [f"event #{n} has no record" for n in range(2, 8)],
    ),
    "event deleted": (
        ["DELETE FROM cve.finding_events WHERE id = 4"],
        ["event #4 of record #3 is gone"],
    ),
    "record inserted at the end": (
        [FORGED.format(seq=7)],
        ["event #999 of record #7 is gone"],
    ),
    "record inserted in the middle": (
        [MOVE.format("seq + 100", ">= 4"), MOVE.format("seq - 99", "> 100")]
        + [FORGED.format(seq=4)],
        [
            "record #5 does not follow the record before it",
            "record #5 was changed",
            "record #6 was changed",
            "record #7 was changed",
            "event #999 of record #4 is gone",
        ],
    ),
    "two records swapped": (
        [MOVE.format(100, "= 3"), MOVE.format(3, "= 4"), MOVE.format(4, "= 100")],
        [
            "record #3 does not follow the record before it",
            "record #3 was changed",
            "record #4 does not follow the record before it",
            "record #4 was changed",
            "record #5 does not follow the record before it",
        ],
    ),
    "last record cut off": ([CUT], ["event #7 has no record"]),
    "record changed with a new hash of its own": (
        [
            OTHER_TIME + "WHERE seq = 3",
            f"UPDATE cve.decision_ledger SET hash = {HASH} WHERE seq = 3",
        ],
        ["record #4 does not follow the record before it"],
    ),
}


@pytest.mark.parametrize("name", ATTACKS)
def test_an_attack_is_found(estate, broken, name):
    statements, problems = ATTACKS[name]
    estate.story()
    assert broken() == []
    estate.attack(*statements)
    assert broken() == problems


def test_a_decision_written_while_the_trigger_was_off(estate, broken):
    estate.story()
    with estate.ledger_trigger_off():
        around = estate.accept(C)
        # C has a decision now, so its retirement belongs in the ledger too
        lines = ["event #1 has no record", f"event #{around} has no record"]
        assert broken() == [
            *lines,
            "trigger finding_events_ledger on cve.finding_events missing or disabled",
        ]
    assert broken() == lines


@pytest.mark.parametrize("pair", [A, B], ids=["same pair", "another pair"])
@pytest.mark.parametrize(
    ("statements", "problems"),
    [
        ([CUT], ["event #7 has no record"]),
        (
            [CUT, "UPDATE cve.finding_events SET actor = 'x' WHERE id = 7"],
            ["event #7 has no record"],
        ),
        (None, ["event #9 has no record"]),
    ],
    ids=["cut off", "cut off and event changed", "trigger off"],
)
def test_it_stays_found_after_further_events(
    estate, broken, statements, problems, pair
):
    """The last record and the decision around the ledger both belong to pair A."""
    estate.story()
    if statements:
        estate.attack(*statements)
    else:
        with estate.ledger_trigger_off():
            assert estate.accept(A) == 9
    assert broken() == problems
    for further in (estate.state, estate.accept, estate.revoke):
        new = further(pair)
        assert estate.recorded()[-1] == new
        assert broken() == problems


def test_a_deleted_decision_does_not_lock_the_pair(estate, broken):
    """B: its only decision is deleted, its retirement has a record (G9)."""
    estate.story()
    estate.attack("DELETE FROM cve.finding_events WHERE id = 5")
    gone = ["event #5 of record #4 is gone"]
    assert broken() == gone
    again = estate.accept(B)
    assert estate.recorded()[-1] == again
    assert broken() == gone
    for further in (estate.state(A), estate.state(B, "reopened"), estate.revoke(B)):
        assert further in estate.recorded()
        assert broken() == gone


def test_a_risk_decision_turned_into_an_approval(estate, broken):
    """B has only this decision, so its retirement (#6) leaves the ledger's source with it and is not named."""
    estate.story()
    estate.attack(
        "UPDATE cve.finding_events SET reason = 'analysis_approved', valid_until = NULL, "
        "rationale = '{\"analysis_id\": 1}' WHERE id = 5"
    )
    changed = ["event #5 is not what record #4 says"]
    assert broken() == changed
    estate.accept(B)
    assert broken() == changed


def test_a_state_event_moved_to_a_finding_without_a_decision(estate, broken):
    estate.story()
    estate.attack("UPDATE cve.finding_events SET host_id = 'scada-01' WHERE id = 2")
    assert broken() == ["event #2 is not what record #1 says"]


TRIGGERS = [
    ("finding_events", "finding_events_ledger"),
    ("finding_events", "finding_events_append_only"),
    ("finding_events", "finding_events_no_truncate"),
    ("decision_ledger", "decision_ledger_append_only"),
    ("decision_ledger", "decision_ledger_no_truncate"),
]


@pytest.mark.parametrize(("table", "trigger"), TRIGGERS)
def test_a_trigger_that_is_off_is_one_line(estate, broken, table, trigger):
    line = f"trigger {trigger} on cve.{table} missing or disabled"
    alter = f"ALTER TABLE cve.{table}"
    for change in (
        f"{alter} DISABLE TRIGGER {trigger}",
        f"{alter} ENABLE REPLICA TRIGGER {trigger}",  # never fires in a normal session
        f"DROP TRIGGER {trigger} ON cve.{table}",
    ):
        estate.owner.execute(change)
        assert broken() == [line]


def test_the_other_checks_run_without_the_triggers(estate, broken):
    estate.story()
    estate.owner.execute("ALTER TABLE cve.decision_ledger DISABLE TRIGGER USER")
    estate.owner.execute("ALTER TABLE cve.finding_events DISABLE TRIGGER USER")
    estate.owner.execute(OTHER_TIME + "WHERE seq = 1")
    assert broken() == [
        "record #1 was changed",
        *(f"trigger {t} on cve.{table} missing or disabled" for table, t in TRIGGERS),
    ]


@pytest.mark.parametrize(
    "instead",
    [
        "BEFORE DELETE ON cve.decision_ledger FOR EACH ROW",
        "BEFORE UPDATE OF seq OR DELETE ON cve.decision_ledger FOR EACH ROW",
        "BEFORE UPDATE OR DELETE ON cve.decision_ledger FOR EACH ROW WHEN (OLD.seq < 0)",
    ],
)
def test_a_trigger_that_does_less_is_not_the_trigger(estate, broken, instead):
    name = "decision_ledger_append_only"
    estate.owner.execute(f"DROP TRIGGER {name} ON cve.decision_ledger")
    estate.owner.execute(
        f"CREATE TRIGGER {name} {instead} EXECUTE FUNCTION cve.block_mutation()"
    )
    assert broken() == [f"trigger {name} on cve.decision_ledger missing or disabled"]


# ---------------------------------------------------------------- found only with signed ledger checkpoints (PROJ-29)


def build_again(estate, start):
    """Every record from `start` to the end: content of today, new hashes."""
    count = len(estate.recorded())
    estate.attack(
        *(
            sql
            for n in range(start, count + 1)
            for sql in (
                f"""UPDATE cve.decision_ledger l SET content = s.content
                      FROM cve.ledger_source s WHERE s.event_id = l.event_id AND l.seq = {n}""",
                f"""UPDATE cve.decision_ledger l SET prev_hash = p.hash
                      FROM cve.decision_ledger p WHERE p.seq = {n - 1} AND l.seq = {n}""",
                f"UPDATE cve.decision_ledger SET hash = {HASH} WHERE seq = {n}",
            )
        )
    )


def intact(records, new):
    return [
        f"Ledger intact: {records} records, {new} without a checkpoint before this run"
    ]


def found(*problems):
    n = len(problems)
    return 1, "", [*problems, f"Ledger broken: {n} problem{'s' if n > 1 else ''}"]


def gone(n):
    return f"record #{n} of a signed checkpoint is gone"


def other(n):
    return f"record #{n} is not the one of its signed checkpoint"


def last_record(estate):
    sql = "SELECT seq || ' ' || hash || E'\\n' FROM cve.decision_ledger ORDER BY seq DESC LIMIT 1"
    return estate.owner.execute(sql).fetchone()[0]


def test_checkpoint_gives_the_last_record_only_if_it_is_new(estate, checkpoint):
    assert checkpoint() == (0, "", ["Ledger intact: no records yet"])
    estate.story()
    code, first, err = checkpoint()
    assert (code, first, err) == (0, last_record(estate), intact(6, 6))
    assert first.startswith("6 ")
    assert checkpoint(first) == (0, "", intact(6, 0))
    estate.accept(C)  # its old retirement comes with it
    code, second, err = checkpoint(first)
    assert (code, second, err) == (0, last_record(estate), intact(8, 2))
    assert checkpoint(first, second) == (0, "", intact(8, 0))


def test_checkpoint_finds_what_verify_finds(estate, checkpoint):
    estate.story()
    _, signed, _ = checkpoint()
    estate.attack("UPDATE cve.finding_events SET actor = 'x' WHERE id = 4")
    assert checkpoint(signed) == found("event #4 is not what record #3 says")


def test_the_real_checkpoint_command(estate):
    estate.story()
    command = [sys.executable, "-m", "cve_triage.ledger", "checkpoint"]

    def run(stdin, **env):
        p = subprocess.run(
            command,
            check=False,
            input=stdin,
            capture_output=True,
            text=True,
            env={**os.environ, **env},
        )
        return p.returncode, p.stdout, p.stderr

    signed = last_record(estate)
    assert run("") == (0, signed, f"{intact(6, 6)[0]}\n")
    estate.attack(CUT, "DELETE FROM cve.finding_events WHERE id = 7")
    assert run(signed) == (1, "", f"{gone(6)}\nLedger broken: 1 problem\n")
    line = "refusing: the database could not be reached (OperationalError)\n"
    assert run(signed, PGPORT="1") == (2, "", line)


def test_checkpoint_without_010(before_010, checkpoint):
    assert checkpoint() == (2, "", [MISSING.strip()])


def test_last_record_and_its_event_removed(estate, broken, checkpoint):
    """`verify` alone sees nothing. The signed ledger checkpoint shows it, also after further decisions."""
    estate.story()
    _, signed, _ = checkpoint()
    estate.attack(CUT, "DELETE FROM cve.finding_events WHERE id = 7")
    assert broken() == []
    assert checkpoint(signed) == found(gone(6))
    for _ in range(2):  # the first one gets the number of the removed record
        estate.accept(B)
        assert broken() == []
        assert checkpoint(signed) == found(other(6))


@pytest.mark.parametrize("start", [1, 3])
def test_event_changed_and_chain_built_again(estate, broken, checkpoint, start):
    """From the changed record to the end is enough. Every ledger checkpoint from there on shows it."""
    estate.state(A)
    estate.state(A, "reopened")
    signed = []
    for step in (estate.accept, estate.accept, estate.revoke):
        step(A)
        signed.append(checkpoint(*signed)[1])
    assert [x.split()[0] for x in signed] == ["3", "4", "5"]
    estate.attack("UPDATE cve.finding_events SET actor = 'x' WHERE id = 4")
    assert broken() == ["event #4 is not what record #4 says"]
    build_again(estate, start)
    assert broken() == []
    assert checkpoint(*signed) == found(other(4), other(5))
    estate.accept(B)
    assert broken() == []
    assert checkpoint(*signed) == found(other(4), other(5))


def test_not_found_written_and_removed_before_any_checkpoint(
    estate, broken, checkpoint
):
    """The limit that stays (docs/cve-triage/ledger.md): what no ledger checkpoint has seen can go unseen."""
    estate.state(A)
    estate.accept(A)
    _, signed, _ = checkpoint()
    estate.accept(B)
    estate.attack(
        "DELETE FROM cve.decision_ledger WHERE seq = 3",
        "DELETE FROM cve.finding_events WHERE id = 3",
    )
    assert broken() == []
    assert checkpoint(signed) == (0, "", intact(2, 0))


# ---------------------------------------------------------------- who may do what

WRITES = [
    """INSERT INTO cve.decision_ledger VALUES (1, 1, 'x', 'x', repeat('0', 64), repeat('1', 64))""",
    "UPDATE cve.decision_ledger SET content = 'x'",
    "DELETE FROM cve.decision_ledger",
    "TRUNCATE cve.decision_ledger",
    "SELECT cve.ledger_add(ARRAY[1]::bigint[])",
]


@pytest.mark.parametrize("who", ["agent", "person"])
def test_nobody_writes_the_ledger(estate, who):
    estate.story()
    conn = getattr(estate, who)
    for sql in WRITES:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(sql)
    assert estate.recorded() == [2, 3, 4, 5, 6, 7]


def test_only_the_agent_reads_the_ledger(estate):
    for relation in ("cve.decision_ledger", "cve.ledger_source"):
        sql = f"SELECT count(*) FROM {relation}"
        assert estate.agent.execute(sql).fetchone() == (0,)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            estate.person.execute(sql)


def test_the_owner_is_stopped_too(estate):
    estate.story()
    for sql in WRITES[1:4]:
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            estate.owner.execute(sql)


@pytest.mark.parametrize(
    "change",
    [
        "ALTER TABLE cve.decision_ledger ADD CONSTRAINT full_disk CHECK (false) NOT VALID",
        "DROP TABLE cve.decision_ledger",
    ],
)
def test_no_decision_without_a_record(estate, change):
    estate.state(A)
    estate.owner.execute(change)
    with pytest.raises(psycopg.Error):
        estate.accept(A)
    count = "SELECT count(*) FROM cve.finding_events"
    assert estate.owner.execute(count).fetchone() == (1,)


# ---------------------------------------------------------------- what is recorded


def test_state_events_come_with_the_first_decision(estate, broken):
    old = [estate.state(A), estate.state(A, "reopened")]
    estate.state(B)
    estate.approve(A)
    assert estate.recorded() == []
    first = estate.accept(A)
    assert estate.recorded() == [*old, first]
    new = estate.state(A)
    estate.state(B, "reopened")
    estate.approve(B)
    assert estate.recorded() == [*old, first, new]
    assert broken() == []


def test_two_pairs_in_one_statement(estate, broken):
    estate.state(A)
    estate.state(B)
    estate.person.execute(
        """INSERT INTO cve.finding_events (cve_id, host_id, event, reason, actor, rationale)
           SELECT 'CVE-2027-0001', h, 'decision', 'acceptance_revoked', 'x', '{}'
             FROM unnest(ARRAY['fw-ot-01', 'hmi-01']) h"""
    )
    assert estate.recorded() == [1, 2, 3, 4]
    assert broken() == []


def test_applied_twice_adds_nothing(estate, broken):
    estate.story()
    apply("010", "010", dsn=OWN)
    assert estate.recorded() == [2, 3, 4, 5, 6, 7]
    assert broken() == []
    estate.attack(CUT)
    apply("010", "010", dsn=OWN)
    assert estate.recorded() == [2, 3, 4, 5, 6]
    assert broken() == ["event #7 has no record"]


def test_old_decisions_are_taken_in_once(before_010, broken):
    estate = before_010
    estate.state(C)
    estate.state(A)
    estate.accept(B)
    estate.approve(C)
    estate.accept(A)
    estate.state(B)
    apply("010", dsn=OWN)
    assert estate.recorded() == [2, 3, 5, 6]
    apply("010", dsn=OWN)
    new = estate.revoke(B)
    assert estate.recorded() == [2, 3, 5, 6, new]
    assert broken() == []


@pytest.mark.parametrize("accept_first", [True, False])
def test_two_connections_at_the_same_time(estate, broken, accept_first):
    """The second waits for the first, and both are recorded."""
    steps = [
        (estate.person, lambda: estate.accept(A)),
        (estate.agent, lambda: estate.state(A)),
    ]
    (first, one), (_, two) = steps if accept_first else reversed(steps)
    ids = []
    second = threading.Thread(target=lambda: ids.append(two()))
    waiting = (
        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted"
    )
    with first.transaction():
        ids.append(one())
        second.start()
        end = time.monotonic() + 20
        while estate.owner.execute(waiting).fetchone() != (1,):
            assert time.monotonic() < end, "the second connection does not wait"
            time.sleep(0.01)
    second.join(20)
    assert len(ids) == 2 and sorted(estate.recorded()) == sorted(ids)
    assert broken() == []


def test_settings_and_special_characters(estate, broken, monkeypatch):
    text = json.dumps(
        {**RATIONALE, "note": "Tür zu\nund Schlüssel | 7.20 \\ \u2028"},
        ensure_ascii=False,
    ).replace("7.2,", "7.20,")
    assert '"cvss": 7.20,' in text
    estate.accept(A, rationale=text)
    for zone, style in (("Asia/Kolkata", "German"), ("America/New_York", "SQL, MDY")):
        estate.person.execute(f"SET TimeZone = '{zone}'")
        estate.person.execute(f"SET DateStyle = '{style}'")
        estate.accept(B, rationale=text)
    stored = "SELECT content FROM cve.decision_ledger WHERE seq = 1"
    assert '"cvss": 7.20' in estate.owner.execute(stored).fetchone()[0]
    assert broken() == []
    monkeypatch.setenv("PGOPTIONS", "-c TimeZone=Asia/Kolkata -c DateStyle=German")
    assert broken() == []


# ---------------------------------------------------------------- a restored dump


def postgres_tools(conn):
    """How to call pg_dump and pg_restore of the server's version: pg_dump refuses a newer server, and the runner
    of the CI has an older one. Then the programs in the server's own container are used."""
    major = conn.info.server_version // 10000
    found = [Path(p).parent for p in [shutil.which("pg_dump")] if p]
    for folder in [*found, *Path("/usr/lib/postgresql").glob("*/bin")]:
        version = subprocess.run(
            [folder / "pg_dump", "--version"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        if f" {major}." in version:
            login = {
                "PGHOST": str(SERVER.get("host", "localhost")),
                "PGPORT": str(SERVER.get("port", 5432)),
                "PGUSER": str(SERVER.get("user", "postgres")),
                "PGPASSWORD": str(SERVER.get("password", "")),
            }
            return lambda tool, *args: ([str(folder / tool), *args], login)
    port = SERVER.get("port", 5432)
    container = subprocess.run(
        ["docker", "ps", "-q", "--filter", f"publish={port}"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    assert len(container) == 1, f"no pg_dump {major} and no container on port {port}"
    user = str(SERVER.get("user", "postgres"))
    return lambda tool, *args: (
        ["docker", "exec", "-i", container[0], tool, "-U", user, *args],
        {},
    )


def test_a_restored_dump_verifies(estate, templates, broken, verify):
    estate.story()
    before = verify()
    tools = postgres_tools(estate.owner)

    def call(tool, *args, data=None):
        command, env = tools(tool, *args)
        return subprocess.run(
            command,
            input=data,
            capture_output=True,
            check=True,
            env={**os.environ, **env},
        ).stdout

    dump = call("pg_dump", "-Fc", DB)
    estate.close()
    templates.execute(f"DROP DATABASE {DB} WITH (FORCE)")
    templates.execute(f"CREATE DATABASE {DB} TEMPLATE template0")
    call("pg_restore", "--exit-on-error", "-d", DB, data=dump)
    assert verify() == before
    with psycopg.connect(OWN, autocommit=True) as conn:
        conn.execute("SET SESSION AUTHORIZATION cve_risk_owner")
        estate.accept(B, conn=conn)
    assert broken() == []
    assert verify()[1].startswith("Ledger intact: 7 records for 2 findings, ")
