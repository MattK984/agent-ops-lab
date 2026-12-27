"""What only Postgres can show: rights, triggers, the refused owner, the schema applied twice, and the two
programs on the real stores.

Skipped unless TEST_INTAKE_DATABASE_URL points at a THROWAWAY database, as a superuser. The tests apply db/
themselves, so `psql` has to be on the path. Most run in a transaction that is rolled back."""

import os
import subprocess
from contextlib import contextmanager
from dataclasses import replace

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict
from support import (
    ALL_DOCUMENTS,
    DOCUMENTS,
    NOW,
    PACK,
    ROOT,
    FixedReader,
    MadeReader,
    days,
    folder_with,
    run_folder,
    signed_in,
)
from test_report import EXPECTED, Rejected, decide_small_set, report

from intake import audit, db
from intake.answer import StoredAnswers
from intake.decide import decide
from intake.mode import DEMO, REAL
from intake.store import APPROVE, REJECT, TAKE_OVER
from intake.text import storable

DSN = os.getenv("TEST_INTAKE_DATABASE_URL") or ""
pytestmark = pytest.mark.skipif(not DSN, reason="TEST_INTAKE_DATABASE_URL not set")

TABLES = ("documents", "refused_files", "proposals", "decisions", "releases", "events")
PASSWORDS = {"intake_worker": "test-only-worker", "intake_review": "test-only-review"}


def apply_schema():
    parts = conninfo_to_dict(DSN)
    names = {"host": "PGHOST", "port": "PGPORT", "user": "PGUSER", "password": "PGPASSWORD", "dbname": "PGDATABASE"}  # fmt: skip
    env = {**os.environ, **{names[k]: str(v) for k, v in parts.items() if k in names}}
    env["INTAKE_WORKER_PASSWORD"] = PASSWORDS["intake_worker"]
    env["INTAKE_REVIEW_PASSWORD"] = PASSWORDS["intake_review"]
    subprocess.run(["sh", str(ROOT / "db" / "apply.sh")], env=env, check=True)


@pytest.fixture(scope="session", autouse=True)
def schema():
    if DSN:
        apply_schema()


class Db:
    """One connection in a transaction that is rolled back. `become` switches the role."""

    def __init__(self, conn):
        self.conn = conn
        self.worker = db.PostgresWorkerStore(self.same_connection)
        self.review = db.PostgresReviewStore(self.same_connection)

    @contextmanager
    def same_connection(self):
        yield self.conn

    def become(self, role):
        self.conn.execute("RESET ROLE")
        if role:
            self.conn.execute(f"SET LOCAL ROLE {role}")

    def rows(self, sql, args=()):
        return self.conn.execute(sql, args).fetchall()

    def refuses(self, sql, args=(), match="permission denied"):
        with pytest.raises(psycopg.Error, match=match), self.conn.transaction():
            self.conn.execute(sql, args)


@pytest.fixture
def pg():
    with (
        psycopg.connect(DSN, autocommit=True) as conn,
        conn.transaction(force_rollback=True),
    ):
        yield Db(conn)


@pytest.fixture
def demo(pg, tmp_path):
    """The three documents and one without an answer, stored as intake_worker. Then the role is that of the
    page. `ids` are in the order c01, c05, c08, by hand."""
    pg.become("intake_worker")
    assert run_folder(pg.worker)[0] == 0
    run_folder(
        pg.worker, folder_with(tmp_path / "in", {"new.txt": "Hello", "a.pdf": ""})
    )
    pg.become("intake_review")
    pg.ids = [p.id for p in pg.review.proposals()]
    return pg


def insert_decision(pg, proposal_id, verdict, given_hash=None, reason="x"):
    (known,) = pg.rows("SELECT hash FROM intake.proposals WHERE id = %s", (proposal_id,))  # fmt: skip
    return (
        (
            "INSERT INTO intake.decisions (proposal_id, proposal_hash, verdict, decided_by, reason, decided_at) "
            "VALUES (%s, %s, %s, 'Kim', %s, now())"
        ),
        (proposal_id, given_hash or known[0], verdict, reason),
    )


def insert_release(pg, proposal_id, given_hash=None):
    (known,) = pg.rows("SELECT hash FROM intake.proposals WHERE id = %s", (proposal_id,))  # fmt: skip
    return (
        "INSERT INTO intake.releases (proposal_id, proposal_hash, released_at) VALUES (%s, %s, now())",
        (proposal_id, given_hash or known[0]),
    )


# ---------------------------------------------------------------- the programs on the real stores


def test_from_the_folder_to_the_audit(demo):
    c01, c05, c08, by_hand = demo.ids
    page = signed_in(demo.review)
    text = page.client.get("/").text
    assert "Waiting for a decision (4)" in text and "a.pdf" in text
    assert page.decide(c01, APPROVE).status_code == 303
    assert page.decide(c05, REJECT, reason="").status_code == 409
    assert page.decide(c05, REJECT, reason="No rollback plan").status_code == 303
    assert page.decide(by_hand, APPROVE).status_code == 409
    assert page.decide(by_hand, TAKE_OVER).status_code == 303
    assert page.client.get(f"/proposal/{c05}/draft").status_code == 404
    download = page.client.get(f"/proposal/{c01}/draft").content
    demo.become("intake_worker")
    first = demo.worker.history(c01)
    assert first.proposal.intact and first.proposal.draft.encode() == download
    text = audit.render(first, DEMO)
    for part in (
        f"Proposal {c01}\n",
        "  name: c01.txt\n",
        "  | Date: 2027-03-20 from 08:00 to 12:00\n",
        "  source: answer written by hand, not by a model\n  tokens: none, no model was called\n",
        '  |   "doc_type": "change_request"',
        "Guard\n  passed\n",
        '  person: Paul Muster <- "Technician: Paul Muster, Auental Automation"\n',
        "Clock of the rules\n  2027-03-01 08:00 (Europe/Berlin)\n",
        "Rules\n  S1: The request is complete and fits every window\n",
        "  next step: schedule\n",
        "(matches the stored content)\n",
        "Draft\n  | PART 1 OF 2",
        "Decision\n  approve by Kim Muster, 2026-12-28 10:30:00 (Europe/Berlin)\n",
        "Release\n  released 2026-12-28 10:30:00 (Europe/Berlin)\n",
        "Refused decisions\n  none",
    ):
        assert part in text
    second = audit.render(demo.worker.history(c05), DEMO)
    assert (
        "  reject by Kim Muster" in second and "  reason: No rollback plan\n" in second
    )
    assert "Release\n  none\n" in second
    assert "reject by Kim Muster: Please give a reason when you reject." in second
    assert demo.worker.history(0) is None
    assert demo.worker.open_since() == [NOW]
    assert c08 not in {r[0] for r in demo.rows("SELECT proposal_id FROM intake.decisions")}  # fmt: skip


def test_a_second_run_changes_nothing(demo, tmp_path):
    demo.become("intake_worker")
    sql = [f"SELECT * FROM intake.{t} ORDER BY 1" for t in TABLES]
    before = [demo.rows(s) for s in sql]
    folder = folder_with(tmp_path / "in", {"new.txt": "Hello", "a.pdf": ""})
    assert run_folder(demo.worker, now=NOW + days(1)) == (0, [])
    run_folder(demo.worker, folder, now=NOW + days(1))
    assert [demo.rows(s) for s in sql] == before
    assert demo.rows("SELECT name, reason FROM intake.refused_files WHERE name <> 'kept'") == [("a.pdf", "not a .txt or .md file")]  # fmt: skip


def test_a_rejected_answer_is_stored(pg, tmp_path):
    pg.become("intake_worker")
    raw = {"doc_type": "other", "summary": "Call 555\x00.", "fields": {}}
    folder = folder_with(tmp_path / "in", {"a.txt": "x"})
    run_folder(pg.worker, folder, FixedReader(storable(raw)))
    ((pid, summary, guard),) = pg.rows("SELECT id, answer->>'summary', guard_result FROM intake.proposals")  # fmt: skip
    assert (summary, guard) == ("Call 555.", "rejected")
    assert "rejected by the guard, not shown on the page" in audit.render(pg.worker.history(pid), DEMO)  # fmt: skip


def test_document_and_proposal_are_stored_together(pg):
    """The second insert fails, so the first one is gone as well."""
    pg.become("intake_worker")

    class Broken(db.PostgresWorkerStore):
        def save_proposal(self, p):
            return super().save_proposal(replace(p, hash="no hash"))

    assert run_folder(Broken(pg.same_connection))[0] == 1
    assert pg.rows("SELECT count(*) FROM intake.documents") == [(0,)]


def test_two_decisions_at_once(demo):
    """The page of the slower one has read the proposal before the faster one has stored its decision."""
    c01 = demo.ids[0]
    seen = demo.review.proposal(c01)

    class Late(db.PostgresReviewStore):
        def proposal(self, proposal_id):
            return seen

    def click(store):
        return decide(store, PACK, NOW, mode=DEMO, proposal_id=c01, proposal_hash=seen.hash, verdict=APPROVE, person="Kim")  # fmt: skip

    assert click(demo.review).stored
    assert click(Late(demo.same_connection)).problem == "This proposal has been decided already."  # fmt: skip
    assert demo.rows("SELECT problem FROM intake.events") == [("This proposal has been decided already.",)]  # fmt: skip
    assert len(demo.rows("SELECT * FROM intake.releases")) == 1


def test_an_unknown_proposal_is_an_event_without_a_number(demo):
    decide(demo.review, PACK, NOW, mode=DEMO, proposal_id=2**40, proposal_hash="", verdict="x", person="Kim")  # fmt: skip
    assert demo.rows("SELECT proposal_id, verdict FROM intake.events") == [(None, "x")]


def test_the_report_reads_the_same_from_postgres(pg, tmp_path):
    """The same set and the same text as in test_report.py, there in memory."""
    pg.become("intake_worker")
    late = MadeReader({"c05.txt": "the model gave no answer in time"})
    assert run_folder(pg.worker, DOCUMENTS, late, mode=REAL)[0] == 0
    folder = folder_with(tmp_path / "in", {"x.txt": "Hello"})
    run_folder(pg.worker, folder, Rejected(), mode=REAL)
    pg.become("intake_review")
    page = signed_in(pg.review, mode=REAL)
    decide_small_set(page)
    pg.become("intake_worker")
    assert report(pg.worker) == EXPECTED
    p = next(p for p in pg.review.proposals() if p.document_name == "c05.txt")
    history = pg.worker.history(p.id)
    assert history is not None
    assert (history.prompt_version, history.input_tokens) == ("intake-v1-made", None)
    assert "was called but gave no answer" in audit.render(history, REAL)


def test_a_database_of_the_skeleton_goes_on(pg):
    """Facts without anything new, stored before: the page shows them, and a decision still fits the hash."""
    pg.become("intake_worker")
    run_folder(pg.worker)
    old = pg.rows("SELECT facts FROM intake.proposals")
    assert not any({"note", "mode"} & set(facts) for (facts,) in old)
    run_folder(pg.worker, ALL_DOCUMENTS, StoredAnswers.of(PACK))
    pg.become("intake_review")
    page = signed_in(pg.review)
    text = page.client.get("/").text
    assert "Waiting for a decision (16)" in text and "Made on purpose" in text
    first = pg.review.proposals()[0]
    assert page.decide(first.id, APPROVE).status_code == 303


# ---------------------------------------------------------------- rights


def test_the_worker_can_not_decide_or_release(demo):
    decision = insert_decision(demo, demo.ids[0], APPROVE)
    release = insert_release(demo, demo.ids[0])
    demo.become("intake_worker")
    demo.refuses(*decision)
    demo.refuses(*release)
    demo.refuses(
        "INSERT INTO intake.events (verdict, decided_by, problem, created_at) VALUES ('', '', '', now())"
    )


def test_the_page_can_not_insert_or_change_a_proposal(demo):
    copy = "document_sha256, created_at, clock, guard_result, facts, next_step, draft, hash"
    demo.refuses(f"INSERT INTO intake.proposals ({copy}) SELECT {copy} FROM intake.proposals")  # fmt: skip
    demo.refuses("INSERT INTO intake.documents SELECT * FROM intake.documents")
    demo.refuses("INSERT INTO intake.refused_files (name, reason, seen_at) VALUES ('a', 'b', now())")  # fmt: skip
    demo.refuses("UPDATE intake.proposals SET draft = 'x'")


@pytest.mark.parametrize("role", list(PASSWORDS))
@pytest.mark.parametrize("table", TABLES)
def test_no_program_may_change_or_remove_a_row(pg, role, table):
    pg.become(role)
    pg.refuses(f"UPDATE intake.{table} SET {'sha256' if table == 'documents' else 'id'} = DEFAULT")  # fmt: skip
    pg.refuses(f"DELETE FROM intake.{table}")
    pg.refuses(f"TRUNCATE intake.{table} CASCADE")
    pg.refuses(f"DROP TABLE intake.{table}", match="must be owner")


def test_all_six_tables_refuse_changes_even_from_the_owner(demo):
    page = signed_in(demo.review)
    page.decide(demo.ids[0], REJECT)  # an event
    page.decide(demo.ids[0], APPROVE)
    demo.become(None)
    for table in TABLES:
        column = "sha256" if table == "documents" else "id"
        assert demo.rows(f"SELECT count(*) FROM intake.{table}")[0][0] > 0
        assign = "sha256 = sha256" if column == "sha256" else {
            "refused_files": "name = name", "proposals": "draft = draft", "decisions": "reason = reason",
            "releases": "released_at = released_at", "events": "problem = problem",
        }[table]  # fmt: skip
        for sql in (
            f"UPDATE intake.{table} SET {assign}",
            f"DELETE FROM intake.{table}",
            f"TRUNCATE intake.{table} CASCADE",
        ):
            demo.refuses(sql, match="append-only")


# ---------------------------------------------------------------- no release without an approval


def test_a_release_needs_a_matching_approval(demo):
    c01, c05, *_ = demo.ids
    demo.refuses(*insert_release(demo, c01), match="no matching approval")
    demo.conn.execute(*insert_decision(demo, c05, REJECT))
    demo.refuses(*insert_release(demo, c05), match="no matching approval")
    demo.conn.execute(*insert_decision(demo, c01, APPROVE))
    demo.refuses(*insert_release(demo, c01, "0" * 64), match="no matching approval")
    demo.conn.execute(*insert_release(demo, c01))
    demo.refuses(*insert_release(demo, c01), match="duplicate key")


def test_a_decision_needs_the_right_hash_a_fitting_verdict_and_a_reason(demo):
    c01, c05, c08, by_hand = demo.ids
    demo.refuses(*insert_decision(demo, c01, APPROVE, "0" * 64), match="foreign key")
    for step in (c01, c05, c08):
        demo.refuses(*insert_decision(demo, step, TAKE_OVER), match="does not fit its step")  # fmt: skip
    for verdict in (APPROVE, REJECT):
        demo.refuses(*insert_decision(demo, by_hand, verdict), match="does not fit its step")  # fmt: skip
    demo.refuses(
        *insert_decision(demo, c01, REJECT, reason=" "), match="check constraint"
    )
    demo.conn.execute(*insert_decision(demo, c01, REJECT))
    demo.refuses(*insert_decision(demo, c01, APPROVE), match="duplicate key")


def test_by_hand_is_never_released(demo):
    """C4: two locks. The second one is tried with the first one open, as the owner."""
    by_hand = demo.ids[-1]
    demo.refuses(*insert_release(demo, by_hand), match="by_hand has nothing to release")
    demo.become(None)
    demo.conn.execute("ALTER TABLE intake.decisions DISABLE TRIGGER verdict_fits_step")
    demo.conn.execute(*insert_decision(demo, by_hand, APPROVE))
    demo.refuses(*insert_release(demo, by_hand), match="by_hand has nothing to release")


# ---------------------------------------------------------------- the check at the start


def test_both_programs_start_with_their_own_role(pg):
    for program, role in ((db.WORKER, "intake_worker"), (db.REVIEW, "intake_review")):
        pg.become(role)
        assert db.require_least_privilege(pg.conn, program) == role


@pytest.mark.parametrize("program", [db.WORKER, db.REVIEW])
def test_both_programs_refuse_the_owner(pg, program):
    with pytest.raises(SystemExit, match="refusing to start.*superuser"):
        db.require_least_privilege(pg.conn, program)


@pytest.mark.parametrize(
    ("sql", "flaw"),
    [
        ("GRANT INSERT ON intake.decisions TO intake_worker", "INSERT on decisions"),
        ("GRANT UPDATE (draft) ON intake.proposals TO intake_worker", "UPDATE on proposals"),
        ("GRANT CREATE ON SCHEMA intake TO intake_worker", "create_on_schema"),
        ("GRANT intake_review TO intake_worker", "member_of_another_role"),
        ("ALTER TABLE intake.releases DISABLE TRIGGER require_approval", "trigger releases.require_approval"),
        ("DROP TRIGGER append_only ON intake.events", "trigger events.append_only"),
    ],
)  # fmt: skip
def test_a_role_with_too_many_rights_is_refused(pg, sql, flaw):
    pg.conn.execute(sql)
    pg.become("intake_worker")
    with pytest.raises(SystemExit, match=flaw):
        db.require_least_privilege(pg.conn, db.WORKER)


def test_start_with_the_real_passwords(monkeypatch):
    parts = conninfo_to_dict(DSN)
    monkeypatch.setenv("PGHOST", str(parts["host"]))
    monkeypatch.setenv("PGPORT", str(parts.get("port", 5432)))
    monkeypatch.setenv("PGDATABASE", str(parts["dbname"]))
    monkeypatch.setenv("PGUSER", "intake_review")
    monkeypatch.setenv("PGPASSWORD", PASSWORDS["intake_review"])
    with db.start(db.REVIEW, DEMO)() as conn:
        assert conn.execute("SELECT current_user").fetchone() == ("intake_review",)
    with pytest.raises(SystemExit, match="INSERT on decisions"):
        db.start(db.WORKER, DEMO)
    monkeypatch.setenv("PGPASSWORD", "wrong")
    with pytest.raises(SystemExit, match="^error: no connection to the database$"):
        db.start(db.REVIEW, DEMO)
    monkeypatch.delenv("PGPASSWORD")
    with pytest.raises(SystemExit, match="no database credentials"):
        db.start(db.REVIEW, DEMO)


def test_the_schema_applied_twice_keeps_data_and_locks():
    """In a real transaction, because db/apply.sh opens its own connection. One row stays in the throwaway
    database: it can't be deleted."""
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute("INSERT INTO intake.refused_files (name, reason, seen_at) VALUES ('kept', 'x', now()) ON CONFLICT DO NOTHING")  # fmt: skip
        conn.execute("GRANT UPDATE ON intake.proposals TO intake_worker")
        apply_schema()
        assert conn.execute("SELECT count(*) FROM intake.refused_files WHERE name = 'kept'").fetchone() == (1,)  # fmt: skip
        with conn.transaction(force_rollback=True):
            conn.execute("SET LOCAL ROLE intake_worker")
            assert db.require_least_privilege(conn, db.WORKER) == "intake_worker"
