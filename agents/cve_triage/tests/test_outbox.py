"""Notification outbox (Q-2.1-09 step 2): state transitions, offline and against Postgres.

The Postgres test is skipped unless TEST_DATABASE_URL points at a THROWAWAY database with
db/init + migrations 002-004 applied. It runs as cve_agent inside a rolled-back transaction.
"""

import os

import pytest

from cve_triage.outbox import MemoryOutbox, PostgresOutbox

DSN = os.getenv("TEST_DATABASE_URL")


def exercise(box):
    a = box.add(
        "daily", [9, 10], "🔴 <b>1 new P1</b>", "cve-digest-run-9.md", "# digest"
    )
    b = box.add("weekly", [7], "weekly", "cve-weekly-2026-11-30.md", "# weekly")
    assert [r["id"] for r in box.pending()] == [a, b]
    assert box.pending()[0]["ref_ids"] == [9, 10] and box.pending()[0]["attempts"] == 0

    box.record(a, error="telegram sendDocument: Bad Gateway")
    [ra, _] = box.pending()
    assert (
        ra["status"] == "pending"
        and ra["attempts"] == 1
        and "Bad Gateway" in ra["last_error"]
    )

    box.record(a, message_id=4711)
    assert [r["id"] for r in box.pending()] == [b]

    box.record(b, error="e1")
    box.record(b, error="e2", give_up=True)
    assert box.pending() == []
    [fb] = box.unreported_failures()
    assert (
        fb["id"] == b
        and fb["status"] == "failed"
        and fb["attempts"] == 2
        and fb["last_error"] == "e2"
    )

    box.record(
        b, message_id=1
    )  # a failed row is final: a late success does not revive it
    box.record(a, error="late")  # nor does a late error touch a sent one
    box.mark_reported([b])
    assert box.unreported_failures() == []
    return a, b


def test_memory_outbox_transitions():
    box = MemoryOutbox()
    a, b = exercise(box)
    assert (
        box.rows[a]["status"] == "sent"
        and box.rows[a]["message_id"] == 4711
        and box.rows[a]["attempts"] == 2
    )
    assert box.rows[b]["status"] == "failed" and box.rows[b]["message_id"] is None


def test_unknown_kind_or_missing_ref_is_refused():
    with pytest.raises(ValueError):
        MemoryOutbox().add("email", [1], "c", "f", "d")
    with pytest.raises(ValueError):
        MemoryOutbox().add("daily", [], "c", "f", "d")


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_postgres_outbox_as_cve_agent():
    import psycopg

    with (
        psycopg.connect(DSN, autocommit=True) as conn,
        conn.transaction(force_rollback=True),
    ):
        with conn.cursor() as cur:
            cur.execute("SET LOCAL ROLE cve_agent")
        box = PostgresOutbox(conn)
        a, b = exercise(box)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT status, message_id, attempts, sent_at IS NOT NULL FROM cve.notifications "
                "WHERE id = %s",
                (a,),
            )
            assert cur.fetchone() == ("sent", 4711, 2, True)
        # what was sent is fixed: no rewriting the payload, no deletes
        for sql in (
            "UPDATE cve.notifications SET caption = 'x' WHERE id = %s",
            "UPDATE cve.notifications SET document = 'x' WHERE id = %s",
            "DELETE FROM cve.notifications WHERE id = %s",
        ):
            with (
                pytest.raises(psycopg.errors.InsufficientPrivilege),
                conn.transaction(),
                conn.cursor() as cur,
            ):
                cur.execute(sql, (b,))
