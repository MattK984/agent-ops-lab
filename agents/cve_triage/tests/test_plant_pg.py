"""PROJ-11 in Postgres, as cve_agent: bundled rows are never recalled, and the weekly digest reads
the bundle name from the stored evidence. Skipped unless TEST_DATABASE_URL is set (CI sets it)."""

from datetime import UTC, datetime, timedelta

import fixtures as fx
import pytest
from test_checkpoint_b import NOW, FakeAssessor, go
from test_decisions_pg import DSN, as_agent, pgstore  # noqa: F401  (fixture)
from test_plant_estate import BUNDLE, PLANT, SCADA_WINDOW, windows

from cve_triage import weekly
from cve_triage.matcher import Inventory
from cve_triage.normalize import normalize

pytestmark = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")


def test_bundled_rows_are_never_recalled(pgstore):  # noqa: F811
    def vec(x):
        v = [0.0] * 384
        v[381], v[377] = 1.0, x  # an unusual direction, see test_trust_pg
        return v

    def row(host, x, evidence):
        return {
            "run_id": run_id,
            "cve_id": "CVE-2026-1001",
            "host_id": host,
            "rule_priority": "P2",
            "final_priority": "P2",
            "rationale": host,
            "recommended_action": None,
            "evidence": evidence,
            "guard_result": "passed",
            "needs_review": False,
            "model": "rule-only",
            "prompt_version": "test",
            "langsmith_run_id": None,
            "embedding": vec(x),
        }

    as_agent(pgstore.conn)
    run_id = pgstore.start_run(NOW, NOW)
    pgstore.save_cves([(normalize(fx.TOMCAT), fx.TOMCAT)])
    pgstore.save_analyses(
        [row(f"b-{i}", 0.0, {"route": "bundle"}) for i in range(5)]
        + [
            row("h-no-route", 0.1, {}),
            row("h-null-route", 0.2, {"route": None}),
            row("h-rule-only", 0.3, {"route": "rule-only"}),
        ]
    )
    got = pgstore.recall(vec(0.0), 3, exclude_run_id=-1)
    assert [r["host_id"] for r in got] == ["h-no-route", "h-null-route", "h-rule-only"]


def test_weekly_reads_bundles_from_the_evidence(pgstore):  # noqa: F811
    plant = Inventory.load(PLANT)
    as_agent(pgstore.conn)
    go(pgstore, plant, [windows("CVE-2026-1091", 8.9)], FakeAssessor())
    d = weekly.load(pgstore.conn, datetime.now(UTC) + timedelta(minutes=1))
    assert weekly.stats(d)["bundle"] == 2
    line = (
        f"- scada-01 · {BUNDLE}: 1 CVE in one change (P2 1) · window: {SCADA_WINDOW}\n"
    )
    assert line in weekly.render(d, plant)
