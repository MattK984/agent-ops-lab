"""What only Postgres can show: grants, triggers, the unique decision, the refused owner, the read-only
findings role, and the files applied twice.

Skipped unless both point at THROWAWAY databases, as a superuser. Needs `psql`, because the files use its
variables.
  TEST_DOCS_DATABASE_URL         db/docs applied (roles docs_agent, docs_approver)
  TEST_DOCS_ESTATE_DATABASE_URL  db/init, all migrations and db/roles/docs_findings_reader.sql applied
                                 (role docs_findings_reader)
Most tests run as a program's role inside a transaction that is rolled back."""

import os
import subprocess
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime

import psycopg
import pytest
from psycopg.conninfo import make_conninfo
from sample_documents import ANSWERS, sample_reader
from support import (
    CASES,
    NOW,
    REPO,
    Clock,
    FakeReader,
    Telegram,
    approver,
    days,
    dry_run,
    fill_inbox,
    reply,
    tap,
    triage,
)

from doc_triage import audit
from doc_triage.dates import BERLIN
from doc_triage.db import (
    AGENT,
    APPROVER,
    PostgresAgentStore,
    PostgresApproverStore,
    require_least_privilege,
)
from doc_triage.findings import Finding, PostgresFindings, read_findings
from doc_triage.store import EventRow

DSN = os.getenv("TEST_DOCS_DATABASE_URL") or ""
ESTATE = os.getenv("TEST_DOCS_ESTATE_DATABASE_URL") or ""
needs_docs = pytest.mark.skipif(not DSN, reason="TEST_DOCS_DATABASE_URL not set")
needs_estate = pytest.mark.skipif(
    not ESTATE, reason="TEST_DOCS_ESTATE_DATABASE_URL not set"
)
ROLES = {AGENT: "docs_agent", APPROVER: "docs_approver"}


class Db:
    """One connection in a transaction that is rolled back; `become` switches the role."""

    def __init__(self, conn):
        self.conn = conn
        self.agent = PostgresAgentStore(conn)
        self.approver = PostgresApproverStore(conn)

    def become(self, role):
        self.conn.execute("RESET ROLE")
        if role:
            self.conn.execute(f"SET LOCAL ROLE {role}")

    def rows(self, sql):
        return self.conn.execute(sql).fetchall()


@contextmanager
def rolled_back(dsn=DSN):
    conn = psycopg.connect(dsn, autocommit=True)
    try:
        with conn.transaction(force_rollback=True):
            yield Db(conn)
    finally:
        conn.close()


@pytest.fixture
def db():
    with rolled_back() as d:
        yield d


@pytest.fixture
def proposed(db, tmp_path):
    """d07 (grant) triaged as docs_agent; then the role is docs_approver."""
    db.become("docs_agent")
    db.telegram = Telegram()
    inbox = fill_inbox(tmp_path / "in", {"d07.txt": CASES["d07"].text})
    assert triage(db.agent, inbox, sample_reader(), db.telegram) == 0
    ((db.id, db.hash),) = db.rows("SELECT id, hash FROM docs.proposals")
    db.become("docs_approver")
    db.approve, db.reject = db.telegram.buttons().values()
    db.program = approver(db.approver, db.telegram, Clock())
    return db


# ---------------------------------------------------------------- the two programs


@needs_docs
def test_from_the_inbox_to_the_release(proposed):
    db = proposed
    db.telegram.queue = [
        tap(db.approve, 1),
        tap(db.approve, 2),
        tap(db.approve, 3, user=1),
    ]
    db.program.step()
    db.program.handle(tap(db.approve, 1))  # repeated update
    assert db.rows(
        "SELECT verdict, proposal_hash, telegram_user_id, message_id FROM docs.decisions"
    ) == [("approve", db.hash, 4711, 103)]
    assert db.rows("SELECT proposal_id, proposal_hash FROM docs.releases") == [
        (db.id, db.hash)
    ]
    assert db.rows("SELECT kind, detail->>'problem' FROM docs.events ORDER BY id") == [
        ("tap_refused", "already decided"),
        ("tap_refused", "wrong user"),
        ("draft_sent", None),
        ("message_edited", None),
    ]
    assert db.approver.open_work() == []
    db.become("docs_agent")
    text = audit.render(audit.history(db.conn, db.id))
    for part in (
        f"Proposal {db.id}\n",
        "  file: d07.txt\n",
        "  guard: passed\n",
        '  person: Jana Beispiel <- "Technician: Jana Beispiel, Nordhang Press Systems"\n',
        "  assets: plc-press-01\n",
        "  next step: grant\n",
        f"  hash: {db.hash} (matches the stored content)\n",
        "  sent, attempts 1, 2027-01-15 08:00:00 (Europe/Berlin), message 103\n",
        "  approve by Telegram user 4711, 2027-01-15 08:00:00 (Europe/Berlin), message 103\n",
        f"  released 2027-01-15 08:00:00 (Europe/Berlin), hash {db.hash}\n",
        "tap_refused: wrong user (tap approve, Telegram user 1)\n",
        "\nTrace: ",
    ):
        assert part in text


@needs_docs
def test_reject_with_a_reason(proposed):
    db = proposed
    db.telegram.queue = [tap(db.reject, 1), reply("Wrong day", 2), reply("Again", 3)]
    db.program.step()
    assert db.rows(
        "SELECT detail->>'text' FROM docs.events WHERE kind = 'reject_reason'"
    ) == [("Wrong day",)]
    assert db.rows("SELECT * FROM docs.releases") == []
    db.become("docs_agent")
    text = audit.render(audit.history(db.conn, db.id))
    assert "reject_reason: Wrong day\n" in text and "Release\n  none\n" in text


@needs_docs
def test_crash_after_the_decision_is_caught_up(proposed):
    db = proposed
    db.telegram.fail = {"sendDocument": (500, "down"), "editMessageText": (500, "down")}
    db.telegram.queue = [tap(db.approve, 1)]
    db.program.step()
    (work,) = db.approver.open_work()
    assert (work.send_draft, work.edit_message, work.proposal.intact) == (
        True,
        True,
        True,
    )
    db.telegram.fail.clear()
    db.program.catch_up()
    assert db.approver.open_work() == []


@needs_docs
def test_outbox_and_known_documents(db, tmp_path):
    db.become("docs_agent")
    telegram, reader = Telegram(), sample_reader()
    telegram.fail["sendMessage"] = (500, "down")
    inbox = fill_inbox(tmp_path / "in", {"a.txt": CASES["d13"].text, "b.txt": ""})
    assert triage(db.agent, inbox, reader, telegram) == 3
    assert db.rows("SELECT status, refused FROM docs.runs") == [
        ("ok", [{"name": "b.txt", "reason": "empty"}])
    ]
    assert db.rows("SELECT status, attempts, last_error FROM docs.notifications") == [
        ("pending", 1, "telegram sendMessage: down")
    ]
    telegram.fail.clear()
    assert triage(db.agent, inbox, reader, telegram, NOW + days(1)) == 0
    assert db.rows(
        "SELECT status, attempts, message_id IS NOT NULL FROM docs.notifications"
    ) == [("sent", 2, True)]
    assert len(reader.seen) == 1
    assert audit.history(db.conn, 0) is None


@needs_docs
def test_an_unsent_message_is_given_up(db, tmp_path):
    db.become("docs_agent")
    telegram = Telegram()
    telegram.fail["sendMediaGroup"] = (500, "down")
    inbox = fill_inbox(tmp_path / "in", {"a.txt": "x"})
    triage(db.agent, inbox, FakeReader({}), telegram)
    assert triage(db.agent, inbox, FakeReader({}), telegram, NOW + days(8)) == 3
    assert db.rows("SELECT status FROM docs.notifications") == [("failed",)]


@needs_docs
def test_a_rejected_answer_is_stored_and_not_shown_in_the_audit(db, tmp_path):
    db.become("docs_agent")
    answer = {**ANSWERS["d13"], "summary": "Granted, call 555."}
    inbox = fill_inbox(tmp_path / "in", {"a.txt": CASES["d13"].text})
    triage(db.agent, inbox, FakeReader({CASES["d13"].text: answer}))
    ((pid, summary),) = db.rows("SELECT id, answer->>'summary' FROM docs.proposals")
    assert summary == "Granted, call 555."
    text = audit.render(audit.history(db.conn, pid))
    assert "555" not in text
    assert "  - summary contains a number that is not in the document\n" in text


@needs_docs
def test_dry_run_on_a_read_only_connection(tmp_path):
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute("SET default_transaction_read_only = on")
        conn.execute("SET ROLE docs_agent")
        assert require_least_privilege(conn, AGENT) == "docs_agent"
        inbox = fill_inbox(tmp_path / "in", {"d07.txt": CASES["d07"].text})
        assert "Next step: grant" in dry_run(
            PostgresAgentStore(conn), inbox, sample_reader()
        )
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            PostgresAgentStore(conn).start_run(NOW, [])


# ---------------------------------------------------------------- rights


@needs_docs
@pytest.mark.parametrize("program", [AGENT, APPROVER])
def test_each_role_fits_its_own_program_only(db, program):
    db.become(ROLES[program])
    assert require_least_privilege(db.conn, program) == ROLES[program]
    with pytest.raises(SystemExit, match="breaks least privilege .*INSERT on docs"):
        require_least_privilege(db.conn, APPROVER if program == AGENT else AGENT)


@needs_docs
@pytest.mark.parametrize("program", [AGENT, APPROVER])
def test_owner_is_refused(db, program):
    with pytest.raises(SystemExit, match="breaks least privilege .superuser"):
        require_least_privilege(db.conn, program)


DECIDE = (
    "INSERT INTO docs.decisions (proposal_id, proposal_hash, verdict, telegram_user_id, message_id, "
    "update_id, decided_at) SELECT id, hash, 'approve', 1, 1, 1, now() FROM docs.proposals"
)
RELEASE = (
    "INSERT INTO docs.releases (proposal_id, proposal_hash, released_at) "
    "SELECT id, hash, now() FROM docs.proposals"
)


@needs_docs
@pytest.mark.parametrize(
    ("role", "sql"),
    [
        ("docs_agent", DECIDE),
        ("docs_agent", RELEASE),
        (
            "docs_agent",
            "INSERT INTO docs.events (kind, created_at) VALUES ('tap_refused', now())",
        ),
        ("docs_agent", "UPDATE docs.proposals SET next_step = 'grant'"),
        ("docs_agent", "UPDATE docs.documents SET body = 'x'"),
        ("docs_agent", "UPDATE docs.notifications SET message = 'x'"),
        ("docs_agent", "UPDATE docs.runs SET refused = '[]'"),
        ("docs_agent", "DELETE FROM docs.proposals"),
        ("docs_agent", "TRUNCATE docs.events"),
        ("docs_agent", "CREATE TABLE docs.x (id int)"),
        ("docs_agent", "DROP TRIGGER require_approval ON docs.releases"),
        ("docs_agent", "SET LOCAL ROLE docs_approver"),
        (
            "docs_approver",
            "INSERT INTO docs.documents VALUES ('x', 1, 'x', 'x', now())",
        ),
        (
            "docs_approver",
            "INSERT INTO docs.proposals (document_sha256) SELECT document_sha256 FROM docs.proposals",
        ),
        ("docs_approver", "SELECT body FROM docs.documents"),
        ("docs_approver", "UPDATE docs.notifications SET status = 'sent'"),
        ("docs_approver", "UPDATE docs.decisions SET verdict = 'approve'"),
        ("docs_approver", "DELETE FROM docs.decisions"),
        ("docs_approver", "TRUNCATE docs.releases"),
        ("docs_approver", "ALTER TABLE docs.releases DISABLE TRIGGER require_approval"),
        ("docs_approver", "SET LOCAL ROLE docs_agent"),
    ],
)
def test_a_role_may_not(proposed, role, sql):
    if sql.startswith("SET LOCAL ROLE"):
        # a superuser session may always switch, so ask for the membership instead
        other = sql.split()[-1]
        assert proposed.rows(f"SELECT pg_has_role('{role}', '{other}', 'MEMBER')") == [
            (False,)
        ]
        return
    proposed.become(role)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        proposed.conn.execute(sql)


@needs_docs
@pytest.mark.parametrize("role", ["docs_approver", None])
def test_no_release_without_an_approval(proposed, role):
    """Also for the owner."""
    proposed.become(role)
    with pytest.raises(psycopg.errors.RaiseException, match="no matching approval"):
        proposed.conn.execute(RELEASE)


@needs_docs
def test_no_release_after_a_rejection(proposed):
    proposed.telegram.queue = [tap(proposed.reject, 1)]
    proposed.program.step()
    with pytest.raises(psycopg.errors.RaiseException, match="no matching approval"):
        proposed.conn.execute(RELEASE)


@needs_docs
def test_one_decision_per_proposal_and_only_with_its_hash(proposed):
    wrong = DECIDE.replace("SELECT id, hash", "SELECT id, repeat('0', 64)")
    with pytest.raises(psycopg.errors.ForeignKeyViolation), proposed.conn.transaction():
        proposed.conn.execute(wrong)
    proposed.conn.execute(DECIDE)
    with pytest.raises(psycopg.errors.UniqueViolation), proposed.conn.transaction():
        proposed.conn.execute(DECIDE.replace("1, 1, 1", "1, 1, 2"))
    first = proposed.approver.decision(proposed.id)
    assert proposed.approver.save_decision(replace(first, update_id=9)) is False


@needs_docs
def test_one_reason_per_proposal(proposed):
    event = EventRow("reject_reason", NOW, proposed.id, {"text": "a"}, 5)
    assert proposed.approver.add_event(event) is True
    assert proposed.approver.add_event(replace(event, update_id=6)) is False
    assert proposed.approver.seen(5) and not proposed.approver.seen(6)


@needs_docs
@pytest.mark.parametrize(
    "table", ["documents", "proposals", "decisions", "releases", "events"]
)
def test_append_only_even_for_the_owner(proposed, table):
    proposed.telegram.queue = [tap(proposed.approve, 1)]
    proposed.program.step()
    proposed.become(None)
    column = {"documents": "file_name", "proposals": "rule", "events": "kind"}.get(
        table, "proposal_hash"
    )
    for sql in (
        f"UPDATE docs.{table} SET {column} = {column}",
        f"DELETE FROM docs.{table}",
        f"TRUNCATE docs.{table} CASCADE",
    ):
        with (
            pytest.raises(psycopg.errors.RaiseException, match="append-only"),
            proposed.conn.transaction(),
        ):
            proposed.conn.execute(sql)


@needs_docs
@pytest.mark.parametrize(
    ("grant", "program", "message"),
    [
        (
            "GRANT INSERT ON docs.releases TO docs_agent",
            AGENT,
            "INSERT on docs.releases",
        ),
        (
            "GRANT INSERT (verdict) ON docs.decisions TO docs_agent",
            AGENT,
            "INSERT on docs.decisions",
        ),
        ("GRANT DELETE ON docs.runs TO docs_agent", AGENT, "DELETE on docs.runs"),
        (
            "GRANT UPDATE (message) ON docs.notifications TO docs_agent",
            AGENT,
            r"UPDATE on docs.notifications \(message\)",
        ),
        ("GRANT docs_approver TO docs_agent", AGENT, "member_of_another_role"),
        ("GRANT CREATE ON SCHEMA docs TO docs_agent", AGENT, "create_on_schema"),
        (
            "GRANT INSERT ON docs.proposals TO docs_approver",
            APPROVER,
            "INSERT on docs.proposals",
        ),
        (
            "GRANT SELECT ON docs.documents TO docs_approver",
            APPROVER,
            "SELECT on docs.documents",
        ),
        (
            "ALTER TABLE docs.releases DISABLE TRIGGER require_approval",
            APPROVER,
            "trigger docs.releases.require_approval missing",
        ),
        ("DROP SCHEMA docs CASCADE", AGENT, "schema docs is missing"),
    ],
)
def test_role_with_too_many_rights_is_refused(db, grant, program, message):
    db.conn.execute(grant)
    db.become(ROLES[program])
    with pytest.raises(SystemExit, match=message):
        require_least_privilege(db.conn, program)


# ---------------------------------------------------------------- applied twice


def apply(files, dsn, **variables):
    settings = [x for k, v in variables.items() for x in ("-v", f"{k}={v}")]
    for f in files:
        subprocess.run(
            [
                "psql",
                dsn,
                "-X",
                "-q",
                "-v",
                "ON_ERROR_STOP=1",
                "--single-transaction",
                *settings,
            ]
            + ["-f", str(f)],
            check=True,
            capture_output=True,
        )


@needs_docs
def test_files_applied_twice():
    """In an own database: data and rights survive, the passwords follow, PUBLIC loses CONNECT."""
    name, agent, second = "docs_twice_test", "docs_twice_agent", "docs_twice_approver"
    own = make_conninfo(DSN, dbname=name)
    files = sorted((REPO / "db" / "docs").glob("*.sql"))

    def run(password):
        apply(
            files,
            own,
            agent_user=agent,
            agent_pw=password,
            approver_user=second,
            approver_pw=password,
        )

    def secrets():
        return admin.execute(
            "SELECT rolpassword FROM pg_authid WHERE rolname = ANY(%s) ORDER BY rolname",
            ([agent, second],),
        ).fetchall()

    with psycopg.connect(DSN, autocommit=True) as admin:
        admin.execute(f"DROP DATABASE IF EXISTS {name}")
        for role in (agent, second):
            admin.execute(f"DROP ROLE IF EXISTS {role}")
        admin.execute(f"CREATE DATABASE {name}")
        try:
            run("first")
            first = secrets()
            with psycopg.connect(own, autocommit=True) as conn:
                conn.execute(f"SET ROLE {agent}")
                PostgresAgentStore(conn).start_run(NOW, [])
                conn.execute("RESET ROLE")
                conn.execute(f"GRANT INSERT ON docs.releases TO {agent}")
            run("second")
            assert len(first) == 2 and not set(first) & set(secrets())
            with psycopg.connect(own, autocommit=True) as conn:
                assert conn.execute("SELECT count(*) FROM docs.runs").fetchone() == (1,)
                for role, program in ((agent, AGENT), (second, APPROVER)):
                    conn.execute(f"SET ROLE {role}")
                    assert require_least_privilege(conn, program) == role
            public = (
                "SELECT count(*) FROM pg_database d, aclexplode(d.datacl) a "
                "WHERE d.datname = %s AND a.grantee = 0"
            )
            assert admin.execute(public, (name,)).fetchone() == (0,)
        finally:
            admin.execute(f"DROP DATABASE {name} WITH (FORCE)")
            for role in (agent, second):
                admin.execute(f"DROP ROLE {role}")


# ---------------------------------------------------------------- the plant database

PAIR = ("CVE-2099-0001", "plc-press-01")
SEED = """
INSERT INTO cve.runs (window_start, window_end) VALUES (now(), now());
INSERT INTO cve.cves (cve_id, raw, cvss_score) VALUES ('CVE-2099-0001', '{}', 9.1), ('CVE-2099-0002', '{}', 5);
INSERT INTO cve.analyses (run_id, cve_id, host_id, rule_priority, final_priority, rationale,
                          recommended_action, guard_result, created_at)
SELECT currval('cve.runs_id_seq'), c, h, 'P2', 'P1', 'r', 'Block the port', 'passed',
       now() - interval '1 hour'
  FROM (VALUES ('CVE-2099-0001', 'plc-press-01'), ('CVE-2099-0002', 'plc-press-01'),
               ('CVE-2099-0001', 'scada-01')) v(c, h);
INSERT INTO cve.runs (window_start, window_end) VALUES (now(), now());
INSERT INTO cve.finding_events (run_id, cve_id, host_id, event, reason, created_at)
SELECT currval('cve.runs_id_seq'), 'CVE-2099-0002', 'plc-press-01', 'retired', 'not_affected',
       now() - interval '1 minute';
"""


@pytest.fixture
def plant():
    with rolled_back(ESTATE) as d:
        d.conn.execute(SEED)
        d.become("docs_findings_reader")
        yield d


@needs_estate
def test_findings_as_the_reader_role(plant):
    pairs = [PAIR, ("CVE-2099-0002", "plc-press-01"), ("CVE-2099-0003", "plc-press-01")]
    assert read_findings(plant.conn, pairs) == {
        PAIR: Finding("P1", "open", "Block the port", "passed"),
        pairs[1]: Finding("P1", "retired", "Block the port", "passed"),
    }


@needs_estate
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT rationale FROM cve.analyses",
        "SELECT cvss FROM cve.current_findings",
        "SELECT raw FROM cve.cves",
        "SELECT actor FROM cve.finding_events",
        "SELECT error FROM cve.runs",
        "SELECT * FROM cve.notifications",
        "INSERT INTO cve.runs (window_start, window_end) VALUES (now(), now())",
        "UPDATE cve.analyses SET final_priority = 'P4'",
        "DELETE FROM cve.finding_events",
        "CREATE TABLE cve.x (id int)",
    ],
)
def test_the_reader_may_not(plant, sql):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        plant.conn.execute(sql)


@needs_estate
def test_a_findings_role_that_can_write_is_refused(plant):
    plant.become(None)
    with pytest.raises(SystemExit, match="can write to the plant database"):
        read_findings(plant.conn, [PAIR])


@needs_estate
def test_the_role_is_limited_and_the_file_can_be_applied_twice():
    file = REPO / "db" / "roles" / "docs_findings_reader.sql"
    role = "docs_twice_reader"
    with psycopg.connect(ESTATE, autocommit=True) as conn:
        try:
            for password in ("first", "second"):
                apply([file], ESTATE, reader_user=role, reader_pw=password)
            row = conn.execute(
                "SELECT rolsuper, rolcreatedb, rolcreaterole, rolinherit, rolconnlimit, rolconfig "
                "FROM pg_roles WHERE rolname = %s",
                (role,),
            ).fetchone()
            assert row == (
                False,
                False,
                False,
                False,
                5,
                ["default_transaction_read_only=on", "statement_timeout=5s"],
            )
        finally:
            conn.execute(f"DROP OWNED BY {role}")
            conn.execute(f"DROP ROLE {role}")


def test_a_plant_database_that_does_not_answer(capsys):
    """Nothing listens on this port of this host."""
    reader = PostgresFindings(
        host="127.0.0.1", port=1, user="x", password="S3CRET", dbname="x"
    )
    assert reader([PAIR]) is None
    err = capsys.readouterr().err
    assert "findings not checked: OperationalError" in err and "S3CRET" not in err


def test_no_findings_password_means_not_checked(monkeypatch):
    monkeypatch.delenv("DOCS_FINDINGS_PASSWORD", raising=False)
    assert PostgresFindings.from_env()([PAIR]) is None


def test_missing_credentials_stop_both_programs(monkeypatch):
    from doc_triage.db import connect

    monkeypatch.setenv("PGUSER", "docs_agent")
    monkeypatch.delenv("PGPASSWORD", raising=False)
    for program in (AGENT, APPROVER):
        with pytest.raises(SystemExit, match=f"Set DOCS_{program.upper()}_USER"):
            connect(program)


def test_berlin_is_the_zone_of_the_audit():
    assert audit._at(datetime(2027, 7, 1, 12, 0, tzinfo=BERLIN)).endswith(
        "12:00:00 (Europe/Berlin)"
    )
