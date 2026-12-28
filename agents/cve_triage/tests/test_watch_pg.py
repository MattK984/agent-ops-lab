"""PROJ-24 in Postgres: migration 009, what the agent may do with a report, the guard numbers, and the command from
the signals to a retried delivery.

Skipped unless TEST_DATABASE_URL points at a throwaway database, as a superuser with `psql` on the path (CI does).
Every test has its own database, created and dropped by the fixture of test_risk_owner_pg.py."""

from datetime import timedelta

import fixtures as fx
import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict
from test_checkpoint_b import FakeAssessor, go
from test_notify import Api
from test_risk_owner_pg import DB, DSN, OWN, apply, own  # noqa: F401  (own: fixture)
from watch_support import NOW, LangSmith, call, signals

from cve_triage import notify, watch
from cve_triage.db import PostgresStore, require_least_privilege
from cve_triage.matcher import Inventory
from cve_triage.watch import GuardNumbers, PostgresWatchStore, days_before

pytestmark = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
START = days_before(NOW, 7)


@pytest.fixture
def owner(own):  # noqa: F811
    """Migrations up to 008; a test applies 009 itself or uses `migrated`."""
    apply("008")
    with psycopg.connect(OWN, autocommit=True) as conn:
        yield conn


@pytest.fixture
def agent(owner):
    with psycopg.connect(OWN, autocommit=True) as conn:
        conn.execute("SET SESSION AUTHORIZATION cve_agent")
        yield conn


@pytest.fixture
def migrated(owner):
    apply("009")


def kinds(conn):
    return [
        r[0]
        for r in conn.execute(
            "SELECT kind FROM cve.notifications ORDER BY id"
        ).fetchall()
    ]


def test_without_009_the_watch_refuses_and_the_daily_run_works(owner, agent):
    store = PostgresWatchStore(agent)
    for argv in ([], ["--dry-run"], ["--demo"]):
        code, _, api = call(argv, signals(), store=store)
        assert code == (
            f"refused: apply db/migrations/009_watch_reports.sql to this database ({DB})"
        )
        assert api.calls == []
    assert require_least_privilege(agent) == "cve_agent"
    daily = PostgresStore(OWN)
    try:
        daily.conn.execute("SET SESSION AUTHORIZATION cve_agent")
        s = go(daily, Inventory.load(fx.INVENTORY), fx.ALL, FakeAssessor())
        box, marks = (
            notify.PostgresOutbox(daily.conn),
            notify.delivered_marks(daily.conn),
        )
        down, up = Api(fail="x").notifier(), Api().notifier()
        first = notify.deliver_daily(
            s, s["digest"], down, "always", outbox=box, marks=marks
        )
        assert first["sent"] is False
        second = notify.deliver_daily(
            s, s["digest"], up, "always", outbox=box, marks=marks
        )
        assert second["sent"] is True and second["retried"]["sent"] == 1
    finally:
        daily.close()
    delivered = "SELECT count(*) FROM cve.digests WHERE delivered_at IS NOT NULL"
    assert owner.execute(delivered).fetchone() == (1,)


def test_009_twice_and_004_again_keep_the_kind(owner, agent):
    add = notify.PostgresOutbox(agent).add
    with pytest.raises(psycopg.errors.CheckViolation):
        add("watch", [1], "c", "f", "d")
    for files in (("009", "009"), ("004",)):
        apply(*files)
        add("watch", [1], "c", "f", "d")
        assert PostgresWatchStore(agent).missing_migration() is None
    assert kinds(owner) == ["watch", "watch"]


def test_half_of_009_is_not_enough(owner, agent, migrated):
    owner.execute(
        "ALTER TABLE cve.notifications DROP CONSTRAINT notifications_kind_check"
    )
    assert PostgresWatchStore(agent).missing_migration() == DB


def test_the_agent_can_only_add_a_report_and_mark_it_delivered(agent, migrated):
    assert require_least_privilege(agent) == "cve_agent"
    code, _, _ = call(["--demo"], store=PostgresWatchStore(agent))
    assert code == 0
    row = agent.execute(
        "SELECT window_start, window_end, problems, delivered_at IS NOT NULL, stats->'demo' "
        "FROM cve.watch_reports"
    ).fetchall()
    assert row == [(START, NOW, 2, True, True)]
    for sql in (
        "UPDATE cve.watch_reports SET markdown = 'x'",
        "UPDATE cve.watch_reports SET problems = 0",
        "UPDATE cve.watch_reports SET stats = '{}'",
        "DELETE FROM cve.watch_reports",
        "TRUNCATE cve.watch_reports",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            agent.execute(sql)


def test_a_failed_send_is_delivered_by_the_retry_command(
    owner, agent, migrated, monkeypatch, capsys
):
    smith = LangSmith(monkeypatch)
    code, _, _ = call(
        [], signals(), store=PostgresWatchStore(agent), api=Api(fail="x"), smith=smith
    )
    state = (
        "SELECT n.status, n.attempts, r.delivered_at IS NOT NULL FROM cve.watch_reports r "
        "JOIN cve.notifications n ON n.kind = 'watch' AND n.ref_ids = ARRAY[r.id]"
    )
    assert code == 3 and owner.execute(state).fetchall() == [("pending", 1, False)]

    # `notify --retry` opens its own connection, as the agent
    owner.execute("ALTER ROLE cve_agent PASSWORD 'ci-only-throwaway'")
    where = conninfo_to_dict(OWN)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("PGHOST", str(where.get("host", "localhost")))
    monkeypatch.setenv("PGPORT", str(where.get("port", 5432)))
    monkeypatch.setenv("PGDATABASE", DB)
    monkeypatch.setenv("PGUSER", "cve_agent")
    monkeypatch.setenv("PGPASSWORD", "ci-only-throwaway")
    up = Api().notifier()
    monkeypatch.setattr(notify.TelegramNotifier, "from_env", classmethod(lambda c: up))
    notify.retry_main()
    assert owner.execute(state).fetchall() == [("sent", 2, True)]


def test_the_report_of_the_week_before(agent, migrated):
    store = PostgresWatchStore(agent)

    def keys(ago, *names, demo=False):
        end = NOW - ago
        r = watch.judge(watch.Signals(), end, guard=None, evals=None, demo=demo)
        r.problems[:] = [watch.Problem(n, n) for n in names]
        store.save(r, "c", "f", "d")

    assert store.keys_before(NOW) == frozenset()
    keys(timedelta(days=8, seconds=1), "too-old")
    keys(timedelta(days=5, hours=23), "too-new")
    assert store.keys_before(NOW) == frozenset()
    keys(timedelta(days=8), "eight-days")
    assert store.keys_before(NOW) == {"eight-days"}
    keys(timedelta(days=7), "a", "b")
    keys(timedelta(days=6), "demo", demo=True)
    assert store.keys_before(NOW) == {"a", "b"}


def test_guard_numbers(owner, agent, migrated):
    owner.execute("INSERT INTO cve.cves (cve_id, raw) VALUES ('CVE-2099-1', '{}')")
    run = owner.execute(
        "INSERT INTO cve.runs (window_start, window_end) VALUES (now(), now()) RETURNING id"
    ).fetchone()[0]

    def rows(n, at, guard="passed", review=False, evidence='{"route": "llm"}'):
        for _ in range(n):
            owner.execute(
                "INSERT INTO cve.analyses (run_id, cve_id, host_id, rule_priority, final_priority, "
                "rationale, guard_result, needs_review, evidence, created_at) "
                "VALUES (%s, 'CVE-2099-1', 'h', 'P1', 'P1', 'x', %s, %s, %s, %s)",
                (run, guard, review, evidence, at),
            )

    store = PostgresWatchStore(agent)
    assert store.guard_numbers(START, NOW) == GuardNumbers()
    second, oldest = timedelta(seconds=1), NOW - timedelta(days=50)
    rows(4, START)
    rows(2, NOW - second, evidence="{}")  # without a route: counts as llm
    rows(3, NOW - second, "rejected", True)
    rows(1, NOW - second, "corrected", True)
    rows(9, NOW - second, review=True, evidence='{"route": "cap"}')
    rows(5, NOW, review=True)
    rows(6, START - second, review=True)
    rows(1, START - second, "rejected", True)
    rows(1, days_before(START, 28), review=True)
    rows(1, days_before(START, 28) - second, review=True)
    rows(1, oldest)
    assert store.guard_numbers(START, NOW) == GuardNumbers(10, 3, 1, 7, oldest)
