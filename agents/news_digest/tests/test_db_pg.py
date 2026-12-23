"""What only Postgres can show: grants, the append-only trigger, the refused owner, and the files in
db/news applied twice.

Skipped unless TEST_NEWS_DATABASE_URL points at a THROWAWAY database, as a superuser, with db/news applied
(role news_agent). Needs `psql`, because the files use its variables. Most tests run as the agent role
inside a transaction that is rolled back."""

import os
import subprocess
from contextlib import contextmanager
from pathlib import Path

import psycopg
import pytest
from psycopg.conninfo import make_conninfo
from sample_week import sample_rater, sample_web
from support import MONDAY, SOURCES, Telegram, Web, days, dry_run
from test_collect import collect
from test_weekly import FULL

from news_digest.db import PostgresStore, require_least_privilege
from news_digest.weekly import run_weekly

DSN = os.getenv("TEST_NEWS_DATABASE_URL") or ""
pytestmark = pytest.mark.skipif(not DSN, reason="TEST_NEWS_DATABASE_URL not set")
FILES = sorted((Path(__file__).resolve().parents[3] / "db" / "news").glob("*.sql"))


@contextmanager
def rolled_back(role="news_agent"):
    store = PostgresStore(DSN)
    try:
        with store.conn.transaction(force_rollback=True):
            if role:
                store.conn.execute(f"SET LOCAL ROLE {role}")
            yield store
    finally:
        store.close()


@pytest.fixture
def store():
    with rolled_back() as s:
        yield s


def weekly(store, telegram, now=MONDAY):
    web, rater = sample_web(), sample_rater()
    return run_weekly(store, web.fetcher(), SOURCES, rater, telegram.notifier, now)


def rows(store, sql):
    return store.conn.execute(sql).fetchall()


def test_agent_role_is_accepted(store):
    assert require_least_privilege(store.conn) == "news_agent"


def test_full_week_as_the_agent_role(store):
    telegram = Telegram(fail=1)
    assert weekly(store, telegram) == 3
    ((status, attempts, caption),) = rows(
        store, "SELECT status, attempts, caption FROM news.notifications"
    )
    assert (status, attempts, caption) == ("pending", 1, FULL)
    assert rows(store, "SELECT iso_year, iso_week, delivered_at FROM news.digests") == [
        (2026, 53, None)
    ]
    assert rows(
        store,
        "SELECT reason, placement, assessment_id IS NOT NULL FROM news.digest_items ORDER BY position",
    ) == [
        ("kev", "message", False),
        ("rated", "message", True),
        ("same_story", "message", False),
        ("rated", "message", True),
        ("not_rated", "message", True),
    ]
    assert rows(
        store,
        "SELECT guard_result, count(*)::int FROM news.assessments GROUP BY 1 ORDER BY 1",
    ) == [("passed", 3), ("rejected", 1)]
    assert rows(
        store,
        "SELECT count(DISTINCT x)::int FROM (SELECT trace_id FROM news.runs UNION ALL "
        "SELECT trace_id FROM news.digests UNION ALL SELECT trace_id FROM news.assessments) t(x)",
    ) == [(1,)]
    # the daily job resends it and stores no item again
    before = rows(store, "SELECT count(*) FROM news.items")
    assert collect(store, sample_web(), telegram, now=MONDAY + days(1)) == 0
    assert rows(store, "SELECT count(*) FROM news.items") == before
    assert rows(store, "SELECT status, attempts FROM news.notifications") == [
        ("sent", 2)
    ]
    assert rows(store, "SELECT delivered_at IS NOT NULL FROM news.digests") == [(True,)]


def test_given_up_digest_is_named_once(store):
    weekly(store, Telegram(fail=1))
    collect(store, Web(), Telegram(fail=1), now=MONDAY + days(1))
    weekly(store, Telegram(), now=MONDAY + days(7))
    weekly(store, Telegram(), now=MONDAY + days(14))
    captions = [
        c for (c,) in rows(store, "SELECT caption FROM news.notifications ORDER BY id")
    ]
    assert ["digest of week 53 of 2026" in c for c in captions] == [False, True, False]


def test_fetch_history(store):
    broken = Web({"cert-vde": b"<broken"})
    collect(store, Web(), now=MONDAY - days(4))
    for n in (3, 2, 1):
        collect(store, broken, now=MONDAY - days(n))
    h = store.fetch_history("cert-vde")
    assert h.recent_ok == (False, False, False)
    assert (h.last_ok, h.first_attempt) == (MONDAY - days(4), MONDAY - days(4))
    assert store.fetch_history("nobody").recent_ok == ()


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE news.assessments SET guard_result = 'passed'",
        "UPDATE news.items SET title = 'x'",
        "UPDATE news.digests SET markdown = 'x'",
        "UPDATE news.notifications SET caption = 'x'",
        "UPDATE news.runs SET trace_id = 'x'",
        "UPDATE news.fetches SET ok = true",
        "DELETE FROM news.assessments",
        "DELETE FROM news.items",
        "TRUNCATE news.assessments",
        "CREATE TABLE news.x (id int)",
        "ALTER TABLE news.items ADD COLUMN x int",
        "DROP TRIGGER assessments_append_only ON news.assessments",
    ],
)
def test_agent_may_not(store, sql):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        store.conn.execute(sql)


@pytest.mark.parametrize(
    "sql",
    ["UPDATE news.assessments SET model = 'x'", "DELETE FROM news.assessments"],
)
def test_assessments_are_append_only_even_for_the_owner(sql):
    with rolled_back(role=None) as store:
        weekly(store, Telegram())
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            store.conn.execute(sql)


def test_owner_is_refused():
    with (
        rolled_back(role=None) as store,
        pytest.raises(SystemExit, match="breaks least privilege .superuser"),
    ):
        require_least_privilege(store.conn)


@pytest.mark.parametrize(
    ("grant", "message"),
    [
        ("GRANT DELETE ON news.items TO news_agent", "DELETE on news.items"),
        (
            "GRANT UPDATE ON news.assessments TO news_agent",
            "UPDATE on news.assessments",
        ),
        (
            "GRANT UPDATE (markdown) ON news.digests TO news_agent",
            r"news.digests \(markdown\)",
        ),
        ("GRANT CREATE ON SCHEMA news TO news_agent", "create_on_schema"),
        (
            "ALTER TABLE news.assessments DISABLE TRIGGER assessments_append_only",
            "append-only trigger",
        ),
        ("DROP SCHEMA news CASCADE", "schema news is missing"),
    ],
)
def test_role_with_too_many_rights_is_refused(grant, message):
    with rolled_back(role=None) as store:
        store.conn.execute(grant)
        store.conn.execute("SET LOCAL ROLE news_agent")
        with pytest.raises(SystemExit, match=message):
            require_least_privilege(store.conn)


def test_dry_run_on_a_read_only_connection():
    store = PostgresStore(DSN, read_only=True)
    try:
        store.conn.execute("SET ROLE news_agent")
        tables = ("runs", "fetches", "items", "assessments", "digests", "notifications")
        count = " UNION ALL ".join(f"SELECT count(*) FROM news.{t}" for t in tables)
        before = rows(store, count)
        assert dry_run(store, sample_web(), sample_rater()) == FULL + "\n"
        assert rows(store, count) == before
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            store.start_run("collect", MONDAY)
    finally:
        store.close()


def test_files_applied_twice():
    """In an own database: data and rights survive, the password follows, PUBLIC loses CONNECT."""
    name, role = "news_twice_test", "news_twice_agent"
    own = make_conninfo(DSN, dbname=name)

    def apply(password):
        for f in FILES:
            subprocess.run(
                [
                    "psql",
                    own,
                    "-X",
                    "-q",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "--single-transaction",
                ]
                + [
                    "-v",
                    f"agent_user={role}",
                    "-v",
                    f"agent_pw={password}",
                    "-f",
                    str(f),
                ],
                check=True,
                capture_output=True,
            )

    with psycopg.connect(DSN, autocommit=True) as admin:
        admin.execute(f"DROP DATABASE IF EXISTS {name}")
        admin.execute(f"DROP ROLE IF EXISTS {role}")
        admin.execute(f"CREATE DATABASE {name}")
        try:
            apply("first")
            secret = "SELECT rolpassword FROM pg_authid WHERE rolname = %s"
            first = admin.execute(secret, (role,)).fetchone()
            store = PostgresStore(own)
            store.conn.execute(f"SET ROLE {role}")
            store.start_run("collect", MONDAY)
            store.close()
            apply("second")
            assert admin.execute(secret, (role,)).fetchone() != first
            store = PostgresStore(own)
            store.conn.execute(f"SET ROLE {role}")
            assert require_least_privilege(store.conn) == role
            assert rows(store, "SELECT count(*)::int FROM news.runs") == [(1,)]
            store.close()
            public = (
                "SELECT count(*)::int FROM pg_database d, aclexplode(d.datacl) a "
                "WHERE d.datname = %s AND a.grantee = 0"
            )
            assert admin.execute(public, (name,)).fetchone() == (0,)
        finally:
            admin.execute(f"DROP DATABASE {name} WITH (FORCE)")
            admin.execute(f"DROP ROLE {role}")
