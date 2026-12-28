"""The status command on Postgres: what the queries read, and that the command can't write.

Skipped unless TEST_NEWS_DATABASE_URL is set (see test_db_pg.py). Tests of the whole command need stored
rows on a second connection, so they use a copy of the database."""

from datetime import timedelta

import psycopg
import pytest
from psycopg.conninfo import make_conninfo
from support import SOURCES, days
from test_db_pg import DSN, rolled_back, rows
from test_status import NOW, SPEC_TEXT, TRACE, berlin

from news_digest import db, status
from news_digest.db import PostgresStore
from news_digest.status import SourceState, attention, read_status, render
from news_digest.store import FetchRow

pytestmark = pytest.mark.skipif(not DSN, reason="TEST_NEWS_DATABASE_URL not set")
TWO = [s for s in SOURCES if s.id in ("bsi-press", "iiot-world")]
OK, TIMEOUT = "ok", "timeout"


@pytest.fixture
def store():
    with rolled_back() as s:
        yield s


def add_run(
    store, job, started, state="ok", error=None, new=0, bsi=OK, iiot=TIMEOUT
) -> int:
    """A run with one fetch per source; `bsi` / `iiot` is "ok" or the error type."""
    run_id = store.start_run(job, started)
    for source, result in (("bsi-press", bsi), ("iiot-world", iiot)):
        ok = result == OK
        row = FetchRow(source, ok, None, 0, new if ok else 0, None if ok else result)
        store.save_fetch(run_id, started, row)
    if state != "running":
        store.finish_run(run_id, state, started, error)
    return run_id


def add_digest(store, run_id, week, end, state="sent", in_message=0, in_file=0):
    """A digest with its items; all texts say SECRET, so that a test sees them if they are printed."""
    (digest_id,) = store.conn.execute(
        "INSERT INTO news.digests (run_id, iso_year, iso_week, window_start, window_end, markdown, "
        "cost_usd, trace_id) VALUES (%s, %s, %s, %s, %s, 'SECRET', 0.0062, %s) RETURNING id",
        (run_id, *week, end - days(7), end, TRACE),
    ).fetchone()
    for n in range(in_message + in_file):
        store.conn.execute(
            "WITH i AS (INSERT INTO news.items (run_id, source, title, url, url_key, published_at, "
            "excerpt, first_seen_at) VALUES (%(run)s, 'bsi-press', 'SECRET', 'https://secret.test', "
            "%(key)s, %(at)s, 'SECRET', %(at)s) RETURNING id) "
            "INSERT INTO news.digest_items (digest_id, item_id, position, reason, placement) "
            "SELECT %(digest)s, id, %(n)s, 'rated', %(place)s FROM i",
            {
                "run": run_id,
                "key": f"{digest_id}/{n}",
                "at": end,
                "digest": digest_id,
                "n": n + 1,
                "place": "message" if n < in_message else "file",
            },
        )
    if state:
        store.conn.execute(
            "INSERT INTO news.notifications (kind, ref_ids, caption, filename, document, status, "
            "attempts, message_id) VALUES ('weekly', %s, 'SECRET', 'f.md', 'SECRET', %s, 1, 1)",
            ([digest_id], state),
        )


def add_example(store):
    """The facts of the example in the spec."""
    add_run(store, "collect", berlin(2027, 1, 2, 6, 45), iiot=OK)
    failed = berlin(2027, 1, 4, 6, 45)
    add_run(store, "collect", failed, "failed", "every source failed", bsi="http")
    end = berlin(2027, 1, 4, 7, 30)
    weekly = add_run(store, "weekly", end)
    add_run(store, "collect", berlin(2027, 1, 5, 6, 45), new=3)
    add_digest(store, weekly, (2027, 1), end, in_message=8, in_file=15)


def test_example_of_the_spec(store):
    add_example(store)
    s = read_status(store, TWO, NOW, 2)
    assert render(s) == SPEC_TEXT


def test_empty_database(store):
    s = read_status(store, TWO, NOW, 7)
    assert (s.runs, s.digests, s.newest) == ([], [], {})
    assert s.sources == [
        SourceState("bsi-press", None),
        SourceState("iiot-world", None),
    ]
    assert attention(s) == [
        "no successful collection in the last 26 hours",
        "no digest for this week (2027-W01)",
    ]


def test_days_limit_only_the_list_of_runs(store):
    add_run(store, "collect", NOW - days(1), "failed", iiot=OK)
    earlier = NOW - days(1) - timedelta(seconds=1)
    add_run(store, "weekly", earlier, "running", iiot=OK)
    s = read_status(store, TWO, NOW, 1)
    assert [(r.job, r.started) for r in s.runs] == [("collect", NOW - days(1))]
    assert attention(s) == [
        "no successful collection in the last 26 hours",
        "collect run of 2027-01-04 09:00 failed",
        "weekly run of 2027-01-04 08:59 never finished",
        "no digest for this week (2027-W01)",
    ]


def test_run_without_fetches(store):
    store.start_run("collect", NOW)
    (run,) = read_status(store, TWO, NOW, 1).runs
    assert (run.status, run.sources, run.items_new) == ("running", 0, 0)


def test_two_against_three_failed_fetches(store):
    add_run(store, "collect", NOW - days(4), iiot=OK)
    add_run(store, "collect", NOW - days(3), iiot="http")
    add_run(store, "collect", NOW - days(2), iiot="http")
    assert read_status(store, TWO, NOW, 7).sources[1] == SourceState(
        "iiot-world", NOW - days(4)
    )
    add_run(store, "collect", NOW - days(1), iiot=TIMEOUT)
    assert read_status(store, TWO, NOW, 7).sources[1] == SourceState(
        "iiot-world", NOW - days(4), True, TIMEOUT
    )


def test_last_four_digests_and_their_delivery(store):
    run_id = add_run(store, "weekly", NOW)
    end = berlin(2027, 1, 4, 7, 30)
    states = [None, "failed", "pending", "sent", "failed"]
    weeks = [(2027, 1), (2026, 53), (2026, 52), (2026, 51), (2026, 50)]
    # stored oldest first, as in real life
    for n in (4, 3, 2, 1, 0):
        add_digest(store, run_id, weeks[n], end - days(7 * n), states[n], n, 1)
    s = read_status(store, TWO, NOW, 7)
    assert [
        (d.week, d.notification, d.attempts, d.in_message, d.in_file) for d in s.digests
    ] == [
        ((2027, 1), None, 0, 0, 1),
        ((2026, 53), "failed", 1, 1, 1),
        ((2026, 52), "pending", 1, 2, 1),
        ((2026, 51), "sent", 1, 3, 1),
    ]


def test_digest_of_this_week_at_the_change_of_year(store):
    end = berlin(2026, 12, 28, 7, 30)
    run_id = add_run(store, "weekly", end)
    add_digest(store, run_id, (2026, 53), end)
    new_year = berlin(2027, 1, 1)
    assert read_status(store, TWO, new_year, 7).has_digest_this_week
    assert not read_status(store, TWO, berlin(2027, 1, 4, 8), 7).has_digest_this_week


@pytest.fixture
def example_db(monkeypatch):
    """A copy of the test database with the example stored; the command connects as the agent role."""
    name = "news_status_test"
    own = make_conninfo(DSN, dbname=name)
    with psycopg.connect(DSN, autocommit=True) as admin:
        source = admin.info.dbname
        admin.execute(f"DROP DATABASE IF EXISTS {name}")
        admin.execute(f'CREATE DATABASE {name} TEMPLATE "{source}"')
        try:
            store = PostgresStore(own)
            add_example(store)
            store.close()
            monkeypatch.setenv(
                "DATABASE_URL", make_conninfo(own, options="-c role=news_agent")
            )
            yield own
        finally:
            admin.execute(f"DROP DATABASE {name} WITH (FORCE)")


def row_counts(dsn):
    with psycopg.connect(dsn) as conn:
        tables = conn.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'news' ORDER BY 1"
        ).fetchall()
        return {
            t: conn.execute(f"SELECT count(*) FROM news.{t}").fetchone()[0]
            for (t,) in tables
        }


def test_command_writes_nothing(example_db, monkeypatch, capsys):
    users, open_store = [], db.open_store

    def open_and_try_to_write(**options):
        store = open_store(**options)
        users.append(rows(store, "SELECT current_user::text"))
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            store.start_run("collect", NOW)
        return store

    monkeypatch.setattr(db, "open_store", open_and_try_to_write)
    before = row_counts(example_db)
    assert len(before) == 7 and before["digest_items"] == 23
    with pytest.raises(SystemExit) as stop:
        status.main(["--days", "2"], clock=lambda: NOW)
    assert stop.value.code == 1
    assert users == [[("news_agent",)]]
    assert row_counts(example_db) == before
    out = capsys.readouterr().out
    assert out.endswith(
        "\nAttention:\n  source iiot-world failed three times in a row\n"
    )
    assert "secret" not in out.lower()


def test_exit_code_0_if_nothing_needs_attention(example_db, monkeypatch, capsys):
    monkeypatch.setattr(status, "load_sources", lambda: TWO[:1])
    with pytest.raises(SystemExit) as stop:
        status.main([], clock=lambda: NOW)
    assert stop.value.code == 0
    out = capsys.readouterr().out
    assert "\nRuns, last 7 days\n" in out
    assert out.endswith("\n\nAttention: nothing\n")


def test_owner_is_refused(example_db, monkeypatch, capsys):
    monkeypatch.setenv("DATABASE_URL", example_db)
    with pytest.raises(SystemExit, match="breaks least privilege"):
        status.main([])
    assert capsys.readouterr().out == ""
