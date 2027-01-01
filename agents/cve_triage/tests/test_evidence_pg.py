"""The evidence pack (PROJ-31) in Postgres, as `cve_agent`: both commands against a real estate database and the attacks
of its owner.

Skipped unless TEST_DATABASE_URL points at a throwaway database (see test_ledger_pg.py, which has the fixtures)."""

import json
import os
import re
import subprocess
import sys

import psycopg
import pytest
from test_decision_cases import PLANT
from test_decisions_pg import DSN
from test_ledger_pg import (
    DB,
    OWN,
    SERVER,
    A,
    B,
    agent_login,  # noqa: F401  (fixture)
    before_010,  # noqa: F401  (fixture)
    estate,  # noqa: F401  (fixture)
    templates,  # noqa: F401  (fixture)
)
from test_risk_owner_pg import apply

from cve_triage import decide, ledger
from cve_triage import explain as explain_tool
from cve_triage.assess import host_controls, host_facts, host_hash
from cve_triage.matcher import Inventory

pytestmark = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
AT = "2027-02-01T12:00:00Z"
FW = next(h for h in Inventory.load(PLANT).hosts if h.id == A[1])
CPES = [s.cpe.raw for s in FW.software if s.cpe.part != "h"]
BASIS = {
    "analysis_id": 1,
    "cvss": 7.2,
    "kev": False,
    "final_priority": "P2",
    "host_hash": host_hash(host_facts(FW.meta)),
    "software": CPES,
    "rule": {},
    "prompt_version": None,
}
RATIONALE = json.dumps(
    {"risk": "PRIVATE risk", "control": host_controls(FW)[0], "basis": BASIS}
)
TESTS = (
    *("T-15-01", "T-15-02", "T-15-03", "T-03-01", "T-03-02", "T-07-01", "T-07-02"),
)
P, F, M, N = "passed", "failed", "missing", "not applicable"


def seed(e, pair=A):
    """An open finding with an analysis, and a successful run 5 hours before AT."""
    e.owner.execute("UPDATE cve.cves SET cvss_score = 7.2")
    e.owner.execute(
        "UPDATE cve.runs SET status = 'ok', window_end = '2027-02-01 07:00+00'"
    )
    e.owner.execute(
        """INSERT INTO cve.analyses (run_id, cve_id, host_id, rule_priority, final_priority, rationale,
                  evidence, guard_result, model)
           VALUES (%s, %s, %s, 'P2', 'P2', 'REJECTED model text', %s, 'rejected', 'made-up')""",
        (e.run, *pair, json.dumps({"cpes": CPES})),
    )


@pytest.fixture
def finding(estate, monkeypatch):  # noqa: F811
    monkeypatch.setenv("CVE_INVENTORY", str(PLANT))
    seed(estate)
    return estate


def run(*argv, stdin="", env=None):
    """The real command in a process of its own."""
    command = [sys.executable, "-m", "cve_triage.evidence", *argv]
    p = subprocess.run(
        command,
        check=False,
        capture_output=True,
        input=stdin.encode(),
        env={**os.environ, **(env or {})},
    )
    return p.returncode, p.stdout, p.stderr.decode()


def pack_bytes(*extra, signed=None, env=None):
    option = () if signed is None else ("--checkpoints", "-")
    code, out, err = run(
        "pack", *A, "--at", AT, *option, *extra, stdin=signed or "", env=env
    )
    assert (code, err) == (0, "")
    return out


def results(pack):
    found = {
        t["id"]: t["result"] for c in pack["3_results"]["controls"] for t in c["tests"]
    }
    assert tuple(found) == TESTS
    return tuple(found.values())


def reasons(pack, test):
    """The failed and missing reasons of one test."""
    return [x["text"] for x in pack["4_missing"] if x["test"] == test]


def signatures(e, word="valid"):
    row = e.owner.execute(
        "SELECT seq || ' ' || hash FROM cve.decision_ledger ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    return f"signatures {word}\n" + (f"{row[0]}\n" if row else "")


def take(e, **kw):
    return json.loads(pack_bytes(signed=signatures(e), **kw))


# ---------------------------------------------------------------- the normal case


def test_everything_passes(finding):
    finding.accept(A, rationale=RATIONALE)
    pack = take(finding)
    assert results(pack) == (P,) * 7
    head = pack["1_head"]
    assert (head["at"], head["database"], head["status"]) == (AT, DB, "open")
    assert head["last_successful_run"] == {"id": 1, "ended_at": "2027-02-01T07:00:00Z"}
    assert pack["2_answer"]["text"] == (
        "Open: risk accepted by Kim PRIVATE until 2027-03-01 (valid)"
    )
    assert pack["4_missing"] == []
    assert "REJECTED" not in json.dumps(pack)


def test_an_open_finding_without_a_decision(finding):
    pack = json.loads(pack_bytes())
    assert results(pack) == (P, M, M, M, N, M, P)
    assert reasons(pack, "T-03-01") == [
        "The signatures of the ledger checkpoints were not checked"
    ]


def test_same_bytes_again(finding):
    """Another system time, time zone, locale and user settings of the process: the same JSON and Markdown."""
    finding.state(A)
    finding.state(A, "reopened")
    finding.accept(A, rationale=RATIONALE)
    signed = signatures(finding)
    first = pack_bytes(signed=signed)
    other = {
        "TZ": "Pacific/Kiritimati",
        "PGTZ": "America/St_Johns",
        "LC_ALL": "C",
        "PYTHONHASHSEED": "7",
    }
    assert pack_bytes(signed=signed, env=other) == first
    clock = (
        "import datetime, sys\n"
        "real = datetime.datetime\n"
        "class Any(type(real)):\n"
        "    def __instancecheck__(cls, v): return isinstance(v, real)\n"
        "class Later(real, metaclass=Any):\n"
        "    @classmethod\n"
        "    def now(cls, tz=None): return real(2031, 5, 5, tzinfo=tz)\n"
        "datetime.datetime = Later\n"
        "from cve_triage import evidence\n"
        "assert evidence.read_at(None).year == 2031\n"
        "sys.exit(evidence.main(sys.argv[1:]))\n"
    )
    argv = ("pack", *A, "--at", "2027-02-01T14:00:00.7+02:00", "--checkpoints", "-")
    p = subprocess.run(
        [sys.executable, "-c", clock, *argv],
        check=True,
        capture_output=True,
        input=signed.encode(),
    )
    assert p.stdout == first
    pages = [run("render", stdin=first.decode(), env=e) for e in (None, other)]
    assert pages[0] == pages[1]
    assert pages[0][0] == 0
    text = json.dumps(json.loads(first), sort_keys=True, indent=2, ensure_ascii=False)
    assert first == f"{text}\n".encode()


def test_it_writes_nothing(finding):
    """Not even with a login that could: the transaction is read-only."""
    finding.accept(A, rationale=RATIONALE)
    with ledger.agent_connection() as conn:
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction), conn.transaction():
            conn.execute(
                "INSERT INTO cve.runs (window_start, window_end) VALUES (now(), now())"
            )
        assert conn.execute("SHOW transaction_isolation").fetchone() == (
            "repeatable read",
        )
        assert conn.execute("SELECT session_user::text").fetchone() == ("cve_agent",)


def test_a_finding_that_is_retired(finding):
    finding.accept(A, rationale=RATIONALE)
    later = finding.owner.execute(
        "INSERT INTO cve.runs (window_start, window_end, status) "
        "VALUES (now(), '2027-02-01 07:00+00', 'ok') RETURNING id"
    ).fetchone()[0]
    finding.run = later
    finding.state(A)
    pack = take(finding)
    assert results(pack) == (P, N, N, P, P, P, P)
    assert pack["1_head"]["status"] == "not open"
    # two runs ended at the same time: the highest id
    assert pack["1_head"]["last_successful_run"]["id"] == later


# ---------------------------------------------------------------- the attacks


def test_accept_case_2_a_removed_acceptance(finding):
    finding.accept(A, rationale=RATIONALE)
    signed = signatures(finding)
    finding.attack("DELETE FROM cve.finding_events WHERE id = 1")
    pack = json.loads(pack_bytes(signed=signed))
    assert results(pack) == (P, M, M, F, F, F, P)
    gone = "event #1 of record #1 is gone"
    assert reasons(pack, "T-03-01") == reasons(pack, "T-03-02") == [gone]


def test_accept_case_2_with_the_triggers_left_off(finding):
    finding.accept(A, rationale=RATIONALE)
    signed = signatures(finding)
    for trigger in ("append_only", "no_truncate"):
        finding.owner.execute(
            f"ALTER TABLE cve.finding_events DISABLE TRIGGER finding_events_{trigger}"
        )
    off = [
        f"trigger finding_events_{t} on cve.finding_events missing or disabled"
        for t in ("append_only", "no_truncate")
    ]
    pack = json.loads(pack_bytes(signed=signed))
    assert results(pack) == (P, P, P, F, P, P, F)
    assert reasons(pack, "T-07-02") == reasons(pack, "T-03-01") == off
    finding.owner.execute("DELETE FROM cve.finding_events WHERE id = 1")
    assert results(json.loads(pack_bytes(signed=signed))) == (P, M, M, F, F, F, F)


def test_a_record_of_another_finding_was_changed(finding):
    finding.accept(A, rationale=RATIONALE)
    finding.accept(B)
    signed = signatures(finding)
    finding.attack(
        "UPDATE cve.decision_ledger SET content = replace(content, 'Kim', 'Tom') WHERE seq = 2"
    )
    pack = json.loads(pack_bytes(signed=signed))
    assert results(pack) == (P, P, P, F, P, P, P)


def test_a_decision_moved_to_another_finding(finding):
    finding.accept(A, rationale=RATIONALE)
    finding.attack("UPDATE cve.finding_events SET host_id = 'hmi-01' WHERE id = 1")
    assert results(take(finding)) == (P, M, M, F, F, F, P)


def test_a_decision_with_another_login(finding):
    finding.accept(A, rationale=RATIONALE, conn=finding.owner)
    pack = take(finding)
    assert results(pack) == (P, P, P, P, P, F, P)
    assert reasons(pack, "T-07-01") == [
        f"Decision #1 (risk_accepted) was written with another login: {SERVER['user']}"
    ]


def test_a_newer_record_and_broken_signatures(finding):
    finding.accept(A, rationale=RATIONALE)
    old = signatures(finding)
    finding.revoke(A)
    pack = json.loads(pack_bytes(signed=old))
    assert results(pack) == (P, M, M, M, P, P, P)
    pack = json.loads(pack_bytes(signed=signatures(finding, "broken")))
    assert results(pack) == (P, M, M, F, P, P, P)
    assert results(json.loads(pack_bytes(signed="signatures valid\n")))[3] == M


# ---------------------------------------------------------------- rights, and what could not be read


def test_too_many_rights_are_a_result_here_and_a_refusal_everywhere_else(
    finding, capsys
):
    finding.accept(A, rationale=RATIONALE)
    finding.owner.execute("GRANT INSERT ON cve.finding_events TO cve_agent")
    finding.owner.execute("GRANT DELETE ON cve.runs TO cve_agent")
    pack = take(finding)
    assert results(pack) == (P, P, P, P, P, P, F)
    assert reasons(pack, "T-07-02") == [
        "Login cve_agent: DELETE on cve.runs",
        (
            "Login cve_agent: INSERT on cve.finding_events.actor, so it could write a decision: "
            "apply db/migrations/008_risk_owner.sql"
        ),
    ]
    with pytest.raises(SystemExit, match="breaks least privilege"):
        explain_tool.main(list(A))
    assert ledger.main(["verify"]) == 2
    assert "breaks least privilege" in capsys.readouterr().err
    for module in ("triage", "weekly", "reconcile", "watch", "notify"):
        argv = [] if module in ("triage", "weekly") else ["--dry-run"]
        argv = ["--retry"] if module == "notify" else argv
        p = subprocess.run(
            [sys.executable, "-m", f"cve_triage.{module}", *argv],
            check=False,
            capture_output=True,
            text=True,
            input="end\n",
            timeout=60,
            env={
                **os.environ,
                "TRIAGE_LLM": "off",
                "TELEGRAM_BOT_TOKEN": "made-up",
                "TELEGRAM_CHAT_ID": "0",
            },
        )
        assert p.returncode != 0, module
        assert "breaks least privilege" in p.stdout + p.stderr, (module, p.stderr)


def test_rights_that_cannot_be_read(finding):
    finding.accept(A, rationale=RATIONALE)
    finding.owner.execute("REVOKE SELECT ON pg_catalog.pg_roles FROM PUBLIC")
    pack = take(finding)
    assert results(pack) == (P, P, P, P, P, P, M)


def test_without_010(before_010, monkeypatch):  # noqa: F811
    monkeypatch.setenv("CVE_INVENTORY", str(PLANT))
    seed(before_010)
    before_010.accept(A, rationale=RATIONALE)
    pack = json.loads(pack_bytes(signed="signatures valid\n"))
    assert results(pack) == (P, P, P, M, M, M, P)


def test_half_of_the_ledger_cannot_be_read(finding):
    """The failed part does not end the transaction for the parts after it."""
    finding.accept(A, rationale=RATIONALE)
    finding.owner.execute("REVOKE SELECT ON cve.decision_ledger FROM cve_agent")
    assert results(take(finding)) == (P, P, P, M, M, M, P)


def test_without_008(finding):
    finding.owner.execute("DROP VIEW cve.ledger_source")
    finding.owner.execute(
        "ALTER TABLE cve.finding_events DROP COLUMN recorded_by CASCADE"
    )
    line = f"refusing: apply db/migrations/008_risk_owner.sql to this database ({DB})\n"
    assert run("pack", *A) == (2, b"", line)


def test_unknown_pair_and_a_database_that_is_down(finding):
    assert run("pack", "CVE-2027-0001", "nobody") == (1, b"", "Unknown pair\n")
    assert run("pack", *A, env={"PGPORT": "1"}) == (
        2,
        b"",
        "refusing: the database could not be reached (OperationalError)\n",
    )
    code, out, err = run("pack", *A, env={"PGPASSWORD": ""})
    assert (code, out, err.count("\n")) == (2, b"", 1)
    finding.owner.execute("REVOKE SELECT ON cve.analyses FROM cve_agent")
    assert run("pack", *A) == (
        2,
        b"",
        "refusing: the database could not be read (permission denied for table analyses)\n",
    )


def test_a_decision_written_by_the_command_of_the_risk_owner(finding):
    """The basis that `decide` stores is complete for T-15-03."""
    from cve_triage.db import PostgresStore

    store = PostgresStore(OWN)
    try:
        state = store.pair_state(*A)
        record = store.analysis_record(state["analysis_id"])
        basis = decide.basis(state, record, FW)
    finally:
        store.close()
    text = json.dumps({"control": host_controls(FW)[0], "basis": basis})
    finding.accept(A, rationale=text)
    assert results(take(finding)) == (P,) * 7


def test_the_agent_may_still_read_after_all_migrations_again(finding):
    """The sources the pack reads are the ones the grants allow; no new grant is needed."""
    finding.accept(A, rationale=RATIONALE)
    apply("010", dsn=OWN)
    assert results(take(finding)) == (P,) * 7
    assert not re.search(r"GRANT|CREATE", pack_bytes().decode())
