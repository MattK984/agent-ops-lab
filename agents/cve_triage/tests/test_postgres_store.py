"""PostgresStore against a real database with the `cve` schema applied.

Skipped unless TEST_DATABASE_URL points at a THROWAWAY database, e.g.
    TEST_DATABASE_URL="host=/tmp/pg port=5433 user=agent_ops dbname=agent_ops" uv run pytest -q
Checkpoint-A tests delete the runs/matches/cves/digests they created; the checkpoint-B test
runs inside a transaction that is rolled back (analyses are append-only and cannot be deleted).
"""

import os
from datetime import UTC, datetime, timedelta

import fixtures as fx
import pytest

from cve_triage import triage
from cve_triage.assess import host_facts, host_hash
from cve_triage.matcher import Inventory
from cve_triage.trust import TIERS

DSN = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")

NOW = datetime(2026, 11, 23, 6, 0, tzinfo=UTC)


@pytest.fixture
def store():
    from cve_triage.db import PostgresStore

    s = PostgresStore(DSN)
    yield s
    with s.conn.transaction(), s.conn.cursor() as cur:
        cur.execute("DELETE FROM cve.matches WHERE cve_id LIKE 'CVE-2026-10%'")
        cur.execute("DELETE FROM cve.cves WHERE cve_id LIKE 'CVE-2026-10%'")
        cur.execute(
            "DELETE FROM cve.digests WHERE run_id IN (SELECT id FROM cve.runs WHERE window_end >= %s)",
            (NOW - timedelta(days=1),),
        )
        cur.execute(
            "DELETE FROM cve.runs WHERE window_end >= %s", (NOW - timedelta(days=1),)
        )
    s.close()


def pages(records):
    def fetch(start, end):
        yield records

    return fetch


def test_run_persists_and_continues(store):
    inv = Inventory.load(fx.INVENTORY)
    s1 = triage.run(store, inv, pages(fx.ALL), now=NOW)
    with store.conn.cursor() as cur:
        cur.execute(
            "SELECT status, cves_fetched, matches_found, langsmith_trace FROM cve.runs WHERE id = %s",
            (s1["run_id"],),
        )
        assert cur.fetchone() == ("ok", 15, 9, s1["langsmith_run_id"])
        cur.execute(
            "SELECT result, count(*) FROM cve.matches WHERE run_id = %s GROUP BY 1 ORDER BY 1",
            (s1["run_id"],),
        )
        assert cur.fetchall() == [
            ("affected", 5),
            ("needs_review", 4),
            ("not_affected", 3),
        ]
        cur.execute(
            "SELECT cvss_score::float, cvss_version, cwe, kev_added::text, raw->>'vulnStatus' "
            "FROM cve.cves WHERE cve_id = 'CVE-2026-1002'"
        )
        assert cur.fetchone() == (9.8, "3.1", ["CWE-787"], "2026-11-19", "Analyzed")
        cur.execute(
            "SELECT match_detail->'evidence'->0->>'why' FROM cve.matches "
            "WHERE run_id = %s AND cve_id = 'CVE-2026-1003'",
            (s1["run_id"],),
        )
        assert "range bound" in cur.fetchone()[0]
    store.conn.commit()

    # Second run: window continues from the first; an older NVD version must not overwrite a newer one
    stale = dict(
        fx.OPENSSH_IN_RANGE,
        lastModified="2026-11-01T00:00:00.000",
        vulnStatus="Modified",
    )
    s2 = triage.run(store, inv, pages([stale]), now=NOW + timedelta(hours=6))
    assert s2["window_start"] == (NOW - triage.OVERLAP).isoformat()
    with store.conn.cursor() as cur:
        cur.execute(
            "SELECT raw->>'vulnStatus' FROM cve.cves WHERE cve_id = 'CVE-2026-1002'"
        )
        assert cur.fetchone()[0] == "Analyzed"
    store.conn.commit()


def test_failed_run_is_recorded(store):
    def broken(start, end):
        raise RuntimeError("NVD down")
        yield  # pragma: no cover

    with pytest.raises(RuntimeError):
        triage.run(store, Inventory.load(fx.INVENTORY), broken, now=NOW)
    with store.conn.cursor() as cur:
        cur.execute("SELECT status, error FROM cve.runs ORDER BY id DESC LIMIT 1")
        status, error = cur.fetchone()
    store.conn.commit()
    assert status == "failed" and "NVD down" in error


def test_checkpoint_b_persists_append_only_analyses_and_digest():
    """Everything inside one transaction that is rolled back, because analyses cannot be deleted."""
    from test_checkpoint_b import FakeAssessor, embed

    from cve_triage.db import PostgresStore

    store = PostgresStore(DSN)
    inv = Inventory.load(fx.INVENTORY)
    try:
        with store.conn.transaction(force_rollback=True):
            w = {
                "start_override": "2020-01-01T00:00:00",
                "end_override": "2020-01-08T00:00:00",
            }
            s1 = triage.run(
                store,
                inv,
                pages(fx.ALL),
                assessor=FakeAssessor(),
                embedder=embed,
                settings={"price_in": 1.0, "price_out": 5.0},
                **w,
            )
            assert s1["stored_analyses"] == 5
            with store.conn.cursor() as cur:
                cur.execute(
                    "SELECT count(*), count(embedding), bool_and(guard_result = 'passed') "
                    "FROM cve.analyses WHERE run_id = %s",
                    (s1["run_id"],),
                )
                assert cur.fetchone() == (5, 5, True)
                cur.execute(
                    "SELECT cost_usd::float FROM cve.runs WHERE id = %s",
                    (s1["run_id"],),
                )
                assert cur.fetchone()[0] == 0.0075
                cur.execute(
                    "SELECT markdown FROM cve.digests WHERE run_id = %s",
                    (s1["run_id"],),
                )
                assert "## P1 · 3" in cur.fetchone()[0]
            fp = store.latest_fingerprints([("CVE-2026-1002", "pay-gw-01")])
            pay_gw = next(h for h in inv.hosts if h.id == "pay-gw-01")
            assert fp == {
                ("CVE-2026-1002", "pay-gw-01"): {
                    "result": "affected",
                    "cvss": 9.8,
                    "kev": "2026-11-19",
                    "host": host_hash(host_facts(pay_gw.meta)),
                }
            }
            # every tier: these are unconfirmed model rows (PROJ-9)
            recalled = store.recall(embed(["x"])[0], 3, exclude_run_id=-1, tiers=TIERS)
            assert len(recalled) == 3 and {"cve_id", "similarity"} <= set(recalled[0])

            # append-only: the trigger blocks UPDATE/DELETE even for the owner; cve_agent lacks the grant
            for sql in (
                "UPDATE cve.analyses SET final_priority = 'P4' WHERE run_id = %s",
                "DELETE FROM cve.analyses WHERE run_id = %s",
            ):
                with (
                    pytest.raises(Exception, match="append-only|permission denied"),
                    store.conn.transaction(),
                    store.conn.cursor() as cur,
                ):
                    cur.execute(sql, (s1["run_id"],))

            # next window, same data: nothing is re-assessed
            s2 = triage.run(
                store,
                inv,
                pages(fx.ALL),
                assessor=FakeAssessor(),
                embedder=embed,
                start_override="2020-01-08T00:00:00",
                end_override="2020-01-09T00:00:00",
            )
            assert s2["assessment"]["unchanged"] == 5 and s2["stored_analyses"] == 0
    finally:
        store.close()


def test_recall_excludes_the_pair_before_the_limit_and_reads_raw_cve_records():
    """Eval freeze reads (PROJ-2), rolled back like the checkpoint-B test."""
    from cve_triage.db import PostgresStore
    from cve_triage.normalize import normalize

    def vec(*head):
        # an unusual direction, so analyses already in the throwaway database rank below these
        v = [0.0] * 384
        v[383], v[382] = 1.0, 0.0
        for i, x in enumerate(head):
            v[380 - i] = x
        return v

    def row(run_id, cve_id, host_id, embedding):
        return {
            "run_id": run_id,
            "cve_id": cve_id,
            "host_id": host_id,
            "rule_priority": "P2",
            "final_priority": "P2",
            "rationale": f"{cve_id} on {host_id}.",
            "recommended_action": None,
            "evidence": {},
            "guard_result": "passed",
            "needs_review": False,
            "model": "test",
            "prompt_version": "test",
            "langsmith_run_id": None,
            "embedding": embedding,
        }

    store = PostgresStore(DSN)
    try:
        with store.conn.transaction(force_rollback=True):
            run_id = store.start_run(NOW, NOW)
            store.save_cves([(normalize(r), r) for r in (fx.TOMCAT, fx.FORTIOS_HIT)])
            pair = ("CVE-2026-1001", "web-ob-01")
            store.save_analyses(
                [
                    row(run_id, *pair, vec()),
                    row(run_id, *pair, vec(0.01)),
                    row(run_id, "CVE-2026-1001", "lb-dmz-01", vec(0.1)),
                    row(run_id, "CVE-2026-1005", "fw-edge-01", vec(0.2)),
                    row(run_id, "CVE-2026-1005", "web-ob-01", vec(0.3)),
                ]
            )
            plain = store.recall(vec(), 3, exclude_run_id=-1, tiers=TIERS)
            assert [(r["cve_id"], r["host_id"]) for r in plain[:2]] == [pair, pair]
            excluded = store.recall(
                vec(), 3, exclude_run_id=-1, exclude_pair=pair, tiers=TIERS
            )
            assert [(r["cve_id"], r["host_id"]) for r in excluded] == [
                ("CVE-2026-1001", "lb-dmz-01"),
                ("CVE-2026-1005", "fw-edge-01"),
                ("CVE-2026-1005", "web-ob-01"),
            ]
            assert store.cve_record("CVE-2026-1001")["id"] == "CVE-2026-1001"
            assert store.cve_record("CVE-2099-0001") is None
    finally:
        store.close()
