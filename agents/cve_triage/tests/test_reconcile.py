"""Current-finding state (PROJ-7, Q-2.3-06): reconcile, finding events, host hash, backlog fix.

Offline: the daily run and the backlog pass through `triage.run` with MemoryStore, the fixture
estate and a fake model (as test_checkpoint_b / test_deferred); inventory changes are made by
running again with a modified copy of the inventory file. Postgres (TEST_DATABASE_URL, 001-008
applied): grants, triggers, `cve.findings_as_of`, the backlog and the weekly digest as cve_agent,
each inside a rolled-back transaction.

First run on the fixture estate assesses five pairs: CVE-2026-1001 web-ob-01 (Tomcat 9.0.80),
-1002 pay-gw-01 (OpenSSH, KEV), -1005 fw-edge-01, -1008 dc-ad-01, -1013 virt-vc-01.
"""

import json
import os
from datetime import UTC, datetime, timedelta

import fixtures as fx
import pytest
import yaml
from test_checkpoint_b import NOW, FakeAssessor, embed, pages
from test_deferred import DEFERRED, backlog_pass, keys

from cve_triage import reconcile, triage, weekly
from cve_triage.db import MemoryStore
from cve_triage.matcher import Inventory
from cve_triage.normalize import NormalizedCve

DSN = os.getenv("TEST_DATABASE_URL")
TOMCAT = ("CVE-2026-1001", "web-ob-01")
DC = ("CVE-2026-1008", "dc-ad-01")
VC = ("CVE-2026-1013", "virt-vc-01")
FW = ("CVE-2026-1005", "fw-edge-01")


# ---------------------------------------------------------------- helpers


def inventory(tmp_path, edit=None, name="inv.yaml"):
    """The fixture estate, optionally changed by `edit(hosts_by_id, doc)`, loaded from a file."""
    doc = yaml.safe_load(fx.INVENTORY.read_text())
    if edit:
        edit({h["id"]: h for h in doc["hosts"]}, doc)
    path = tmp_path / name
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    return Inventory.load(path)


def drop_host(host_id):
    def edit(_hosts, doc):
        doc["hosts"] = [h for h in doc["hosts"] if h["id"] != host_id]

    return edit


def tomcat_past_fix(hosts, _doc):
    hosts["web-ob-01"]["software"][0]["cpe"] = (
        "cpe:2.3:a:apache:tomcat:9.0.83:*:*:*:*:*:*:*"
    )


def set_fact(host_id, **facts):
    def edit(hosts, _doc):
        hosts[host_id].update(facts)

    return edit


DAY = 0


def day(store, inv, records=(), assessor="fake", **kw):
    """One daily run, one day after the previous one (window follows the last ok run)."""
    global DAY
    DAY += 1
    llm = FakeAssessor() if assessor == "fake" else assessor
    s = triage.run(
        store,
        inv,
        pages(records),
        now=NOW + timedelta(days=DAY),
        assessor=llm,
        embedder=kw.pop("embedder", embed),
        settings={"price_in": 1.0, "price_out": 5.0, **kw},
    )
    return s, llm


def events(store, kind=None):
    return [
        (e["cve_id"], e["host_id"], e["event"], e["reason"])
        for e in store.finding_events
        if kind is None or e["event"] == kind
    ]


def status(store):
    return {k: f["status"] for k, f in store.current_findings().items()}


def assessed(store, run_id):
    return {
        (a["cve_id"], a["host_id"]) for a in store.analyses if a["run_id"] == run_id
    }


@pytest.fixture
def base(tmp_path):
    """A store after a first full run with the unchanged fixture estate."""
    store, inv = MemoryStore(), inventory(tmp_path)
    day(store, inv, fx.ALL)
    return store, inv


# ---------------------------------------------------------------- reconcile in the daily run


def test_host_removed_retires_its_pairs(base, tmp_path):
    store, _ = base
    s, llm = day(store, inventory(tmp_path, drop_host("dc-ad-01")))
    assert events(store) == [(*DC, "retired", "host_removed")]
    assert store.finding_events[0]["run_id"] == s["run_id"]
    assert store.finding_events[0]["detail"]["inventory_sha256"]
    assert s["reconcile"] == {
        "checked": 5,
        "retired": {"host_removed": 1, "not_affected": 0, "needs_review": 0},
        "reopened": 0,
        "host_changed": 0,
        "kev_restored": 0,
        "software_changed": 0,
    }
    assert status(store)[DC] == "retired" and llm.calls == []
    assert s["stored_analyses"] == 0  # retiring writes no analysis


def test_version_past_the_fix_retires_not_affected(base, tmp_path):
    store, _ = base
    s, _ = day(store, inventory(tmp_path, tomcat_past_fix))
    assert events(store) == [(*TOMCAT, "retired", "not_affected")]
    detail = store.finding_events[0]["detail"]["matcher"]
    assert [m["result"] for m in detail] == ["not_affected"]
    assert s["reconcile"]["retired"]["not_affected"] == 1


def test_matcher_no_longer_sure_retires_needs_review(base, tmp_path):
    store, inv = base
    # NVD pulls the analysis of CVE-2026-1001: no CPE configuration, product named by its CNA
    pulled = fx.cve(
        "CVE-2026-1001",
        status="Received",
        metrics={},
        source="security@apache.org",
        desc="Apache Tomcat request smuggling.",
    )
    pulled["lastModified"] = "2026-11-25T10:00:00.000"
    # newer NVD data wins: retired in the same run, with the reason from the NVD match
    s, _ = day(store, inv, [pulled])
    assert events(store) == [(*TOMCAT, "retired", "needs_review")]
    assert store.finding_events[0]["detail"]["source"] == "nvd"
    assert s["reconcile"]["retired"]["needs_review"] == 1
    # the stored record is the pulled one now: the next run agrees and writes nothing new
    s, _ = day(store, inv)
    assert events(store) == [(*TOMCAT, "retired", "needs_review")]
    assert s["reconcile"] == reconcile.empty_counts(5)


@pytest.mark.parametrize(
    "fact",
    [
        {"zone": "dmz"},
        {"criticality": "medium"},
        {"compensating_controls": ["Tiering model for admin accounts"]},
    ],
)
def test_host_fact_change_reassesses_once(base, tmp_path, fact):
    store, _ = base
    changed = inventory(tmp_path, set_fact("dc-ad-01", **fact))
    s, llm = day(store, changed)  # quiet NVD day: reconcile alone finds the change
    assert llm.calls == [[DC]] and assessed(store, s["run_id"]) == {DC}
    assert s["assessment"]["host_changed"] == 1
    assert s["reconcile"]["host_changed"] == 1 and events(store) == []
    s, llm = day(store, changed)
    assert llm.calls == [] and s["stored_analyses"] == 0
    assert s["reconcile"]["host_changed"] == 0
    # the NVD window replays the CVE: still unchanged
    s, llm = day(store, changed, [fx.WINDOWS_RANGE])
    assert llm.calls == [] and s["assessment"]["unchanged"] == 1


def test_host_change_counted_when_the_nvd_window_has_the_cve(base, tmp_path):
    store, _ = base
    s, llm = day(store, inventory(tmp_path, set_fact("dc-ad-01", zone="dmz")), fx.ALL)
    assert llm.calls == [[DC]]  # handled once, from the NVD match
    assert s["reconcile"]["host_changed"] == 1 and s["assessment"]["host_changed"] == 1


def test_unchanged_inventory_is_invisible(base):
    store, inv = base
    s, llm = day(store, inv)
    assert s["reconcile"] == reconcile.empty_counts(5)
    assert events(store) == [] and llm.calls == [] and s["stored_analyses"] == 0
    assert "Current state" not in s["digest"]
    s, llm = day(store, inv, fx.ALL)  # NVD replay of every record: nothing either
    assert s["assessment"]["unchanged"] == 5 and llm.calls == []
    assert events(store) == []


def test_legacy_fingerprints_cause_no_reassessment(base, tmp_path):
    store, inv = base
    for a in store.analyses:  # rows written before the host hash existed
        a["evidence"]["fingerprint"].pop("host")
    s, llm = day(store, inv, fx.ALL)  # deploy day: same estate, NVD replay
    assert s["assessment"]["unchanged"] == 5 and llm.calls == []
    changed = inventory(tmp_path, set_fact("dc-ad-01", zone="dmz"))
    s, llm = day(store, changed, fx.ALL)
    assert s["reconcile"]["host_changed"] == 0 and s["assessment"]["host_changed"] == 0
    assert llm.calls == [] and s["assessment"]["unchanged"] == 5


def test_retired_then_affected_again_via_reconcile(base, tmp_path):
    store, inv = base
    day(store, inventory(tmp_path, tomcat_past_fix))
    s, llm = day(store, inv)  # rolled back to 9.0.80
    assert events(store, "reopened") == [(*TOMCAT, "reopened", "affected_again")]
    reopened = store.finding_events[-1]
    assert reopened["run_id"] == s["run_id"]
    assert reopened["detail"]["source"] == "reconcile"
    assert llm.calls == [[TOMCAT]] and s["reconcile"]["reopened"] == 1
    new = store.analyses[-1]
    assert (new["cve_id"], new["host_id"]) == TOMCAT
    assert new["evidence"]["previous_fingerprint"] is None  # assessed as new
    assert status(store)[TOMCAT] == "open"
    s, llm = day(store, inv, fx.ALL)  # and settled: nothing more happens
    assert llm.calls == [] and len(events(store, "reopened")) == 1
    assert s["reconcile"] == reconcile.empty_counts(5)


def test_retired_then_affected_again_via_the_nvd_window(base, tmp_path):
    store, _ = base
    patched = inventory(tmp_path, tomcat_past_fix)
    day(store, patched)
    # newer NVD data: the fix was incomplete, 9.0.83 is affected too
    widened = fx.cve(
        "CVE-2026-1001",
        fx.conf(
            fx.node(
                fx.m(
                    "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
                    si="9.0.0-M1",
                    ee="9.0.90",
                )
            )
        ),
    )
    widened["lastModified"] = "2026-11-26T10:00:00.000"
    _, llm = day(store, patched, [widened])
    assert events(store, "reopened") == [(*TOMCAT, "reopened", "affected_again")]
    assert store.finding_events[-1]["detail"]["source"] == "nvd"
    assert llm.calls == [[TOMCAT]]
    assert store.analyses[-1]["evidence"]["previous_fingerprint"] is None


def test_pair_in_reconcile_and_nvd_window_is_handled_once(base, tmp_path):
    store, inv = base
    day(store, inventory(tmp_path, tomcat_past_fix))
    s, llm = day(store, inv, [fx.TOMCAT])  # both paths find the pair affected again
    assert len(events(store, "reopened")) == 1
    assert store.finding_events[-1]["detail"]["source"] == "nvd"  # NVD wins
    assert llm.calls == [[TOMCAT]] and s["stored_analyses"] == 1


def test_nvd_window_keeps_a_pair_reconcile_would_retire(base, tmp_path):
    """A planned retirement is dropped when the newer NVD data says the pair is affected."""
    store, _ = base
    patched = inventory(tmp_path, tomcat_past_fix)
    widened = fx.cve(
        "CVE-2026-1001",
        fx.conf(fx.node(fx.m("cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*", ee="9.0.90"))),
    )
    day(store, patched, [widened])
    assert events(store) == [] and status(store)[TOMCAT] == "open"


def test_nvd_window_no_longer_affected_retires_in_the_same_run(base):
    """Newer NVD data wins also for retirements: a corrected range retires the pair at once."""
    store, inv = base
    corrected = fx.cve(
        "CVE-2026-1001",
        fx.conf(
            fx.node(
                fx.m(
                    "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
                    si="11.0.0-M1",
                    ee="11.0.2",
                )
            )
        ),
    )
    corrected["lastModified"] = "2026-11-27T10:00:00.000"
    s, llm = day(store, inv, [corrected])
    assert events(store) == [(*TOMCAT, "retired", "not_affected")]
    assert store.finding_events[0]["detail"]["source"] == "nvd"
    assert s["reconcile"]["retired"]["not_affected"] == 1 and llm.calls == []
    s, _ = day(store, inv)  # the stored record agrees: nothing more
    assert len(events(store)) == 1 and s["reconcile"] == reconcile.empty_counts(5)


def test_reopened_pair_is_assessed_after_a_failed_run(base, tmp_path):
    """The reopened event is committed before select; if the run then fails, the next run
    still assesses the pair as new (and writes no second event)."""
    store, inv = base
    day(store, inventory(tmp_path, tomcat_past_fix))

    def broken_embedder(texts):
        raise RuntimeError("embedding model crashed")

    with pytest.raises(RuntimeError):
        day(store, inv, embedder=broken_embedder)
    assert events(store, "reopened") == [(*TOMCAT, "reopened", "affected_again")]
    assert status(store)[TOMCAT] == "open"
    s, llm = day(store, inv)
    assert llm.calls == [[TOMCAT]]
    assert store.analyses[-1]["evidence"]["previous_fingerprint"] is None
    assert len(events(store, "reopened")) == 1 and s["reconcile"]["reopened"] == 0
    s, llm = day(store, inv)  # settled
    assert llm.calls == [] and s["stored_analyses"] == 0


def test_dry_run_names_a_reopened_pair_not_assessed_yet(base, tmp_path, capsys):
    store, inv = base
    day(store, inventory(tmp_path, tomcat_past_fix))
    with pytest.raises(RuntimeError):
        day(store, inv, embedder=lambda t: (_ for _ in ()).throw(RuntimeError("x")))
    assert reconcile.main(["--dry-run"], store=store, inventory=inv) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["pairs"] == [
        {
            "action": "reassess",
            "cve_id": TOMCAT[0],
            "host_id": TOMCAT[1],
            "reason": "reopened_not_assessed",
        }
    ]


def test_reconcile_runs_without_a_model(tmp_path):
    store, inv = MemoryStore(), inventory(tmp_path)
    day(store, inv, fx.ALL, assessor=None)  # TRIAGE_LLM=off: rule floor only
    s, _ = day(store, inventory(tmp_path, drop_host("dc-ad-01")), assessor=None)
    assert events(store) == [(*DC, "retired", "host_removed")]
    assert s["model"] == "none" and s["reconcile"]["retired"]["host_removed"] == 1
    # neither model nor embedder (checkpoint-A behaviour): still reconciled
    s, _ = day(
        store,
        inventory(
            tmp_path,
            lambda h, d: (drop_host("dc-ad-01")(h, d), drop_host("virt-vc-01")(h, d)),
        ),
        assessor=None,
        embedder=None,
    )
    assert events(store)[-1] == (*VC, "retired", "host_removed")


def test_reconcile_makes_no_nvd_call_when_the_window_fails(base, tmp_path):
    """Reconcile reads only the store; a failed NVD fetch writes no events (one transaction)."""
    store, _ = base

    def broken(start, end):
        raise RuntimeError("NVD down")
        yield []

    with pytest.raises(RuntimeError):
        triage.run(
            store,
            inventory(tmp_path, drop_host("dc-ad-01")),
            broken,
            now=NOW + timedelta(days=1000),
            assessor=FakeAssessor(),
            embedder=embed,
        )
    assert events(store) == [] and list(store.runs.values())[-1]["status"] == "failed"


def test_run_digest_shows_the_reconcile_line_only_when_something_changed(
    base, tmp_path
):
    store, inv = base
    quiet, _ = day(store, inv)
    assert "Current state" not in quiet["digest"]
    s, _ = day(store, inventory(tmp_path, drop_host("dc-ad-01")))
    assert (
        "| Current state (reconcile, 5 pairs checked) | retired 1 (host removed 1 · "
        "not affected 0 · needs review 0) · reopened 0 · host facts changed 0 |"
    ) in s["digest"]
    assert "Nothing new or changed" in s["digest"]
    assert s["p1"] == []  # the alert only ever reads new or changed analyses


# ---------------------------------------------------------------- backlog pass


def test_backlog_pass_retires_dead_pairs_and_fills_the_cap(tmp_path):
    store, inv, llm = MemoryStore(), inventory(tmp_path), FakeAssessor()
    day(store, inv, fx.ALL, assessor=llm, cap=2)
    assert keys(store.deferred_backlog()) == DEFERRED  # fw-edge-01 at the top
    no_fw = inventory(tmp_path, drop_host("fw-edge-01"))
    s = backlog_pass(store, no_fw, llm, cap=2)
    assert sorted(llm.calls[-1]) == sorted([VC, DC])  # cap filled from the next pairs
    assert s["backlog"] == {"before": 3, "picked": 2, "retired": 1, "left": 0}
    assert events(store) == [(*FW, "retired", "host_removed")]
    assert store.finding_events[0]["run_id"] == s["run_id"]
    assert "retired on the way (no longer affected): 1" in s["digest"]
    # it does not come back
    assert store.deferred_backlog() == []
    again = backlog_pass(store, no_fw, llm, cap=2)
    assert again["backlog"] == {"before": 0, "picked": 0, "retired": 0, "left": 0}
    assert len(events(store)) == 1


def test_backlog_pass_reads_open_deferred_pairs_only(tmp_path):
    store, inv, llm = MemoryStore(), inventory(tmp_path), FakeAssessor()
    day(store, inv, fx.ALL, assessor=llm, cap=2)
    day(store, inventory(tmp_path, drop_host("virt-vc-01")), assessor=llm, cap=2)
    assert keys(store.deferred_backlog()) == [FW, DC]  # same order, retired pair gone


# ---------------------------------------------------------------- weekly digest (offline)


def week(**kw):
    from test_weekly import data, row

    d = data(
        open=[
            row("CVE-2026-1", "dc-ad-01", "P1", days_ago=2),
            row("CVE-2026-2", "dc-ad-01", "P2", days_ago=45),  # stale, still open
            row("CVE-2026-3", "app-01", "P3", route="rule-only", days_ago=31),
        ],
        events={"retired": 4, "reopened": 1},
    )
    d.update(kw)
    return d


def test_weekly_counts_stale_open_findings_and_events():
    st = weekly.stats(week())
    assert st["open"] == {"P1": 1, "P2": 1, "P3": 1, "P4": 0}  # no age cutoff
    assert st["open_stale"] == 2 and (st["retired"], st["reopened"]) == (4, 1)
    md = weekly.render(week())
    assert "## Open now · current findings" in md
    assert (
        "Stale (latest assessment > 30 days)" in md
        and "| 1 | 1 | 1 | 0 | 0 | 0 | 2 |" in md
    )
    assert "| Pairs retired / reopened (current state) | 4 / 1 |" in md
    cap = weekly.caption(week())
    assert "stale 2" in cap and "Retired 4 · reopened 1" in cap
    assert weekly.stats(week(open_days=60))["open_stale"] == 0


# ---------------------------------------------------------------- dry run


def snapshot(store):
    return json.dumps(
        [
            store.runs,
            store.analyses,
            store.finding_events,
            store.digests,
            len(store.matches),
            sorted(store.cves),
        ],
        default=str,
        sort_keys=True,
    )


def test_dry_run_reports_and_writes_nothing(base, tmp_path, capsys):
    store, _ = base
    day(
        store, inventory(tmp_path, tomcat_past_fix, name="patched.yaml")
    )  # TOMCAT retired
    changed = inventory(
        tmp_path,
        lambda hosts, doc: (
            drop_host("dc-ad-01")(hosts, doc),
            set_fact("virt-vc-01", zone="dmz")(hosts, doc),
        ),
    )  # and Tomcat back on 9.0.80
    before = snapshot(store)
    assert reconcile.main(["--dry-run"], store=store, inventory=changed) == 0
    report = json.loads(capsys.readouterr().out)
    assert snapshot(store) == before
    assert report == {
        "dry_run": True,
        "checked": 5,
        "retired": {"host_removed": 1, "not_affected": 0, "needs_review": 0},
        "reopened": 1,
        "host_changed": 1,
        "kev_restored": 0,
        "software_changed": 0,
        "pairs": [
            {
                "action": "retire",
                "cve_id": DC[0],
                "host_id": DC[1],
                "reason": "host_removed",
            },
            {
                "action": "reopen",
                "cve_id": TOMCAT[0],
                "host_id": TOMCAT[1],
                "reason": "affected_again",
            },
            {
                "action": "reassess",
                "cve_id": VC[0],
                "host_id": VC[1],
                "reason": "host_changed",
            },
        ],
    }


def test_dry_run_with_the_unchanged_inventory_is_all_zero(base, capsys):
    store, inv = base
    assert reconcile.main(["--dry-run"], store=store, inventory=inv) == 0
    report = json.loads(capsys.readouterr().out)
    assert report == {"dry_run": True, **reconcile.empty_counts(5), "pairs": []}


def test_without_dry_run_it_refuses(base, capsys):
    store, inv = base
    before = snapshot(store)
    assert reconcile.main([], store=store, inventory=inv) != 0
    assert "refusing to run" in capsys.readouterr().err
    assert snapshot(store) == before


def test_dry_run_needs_the_agent_credentials(monkeypatch, tmp_path):
    for var in ("DATABASE_URL", "PGUSER", "PGPASSWORD"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("CVE_INVENTORY", str(fx.INVENTORY))
    with pytest.raises(SystemExit, match="no agent database credentials"):
        reconcile.main(["--dry-run"])


def test_dry_run_module_refuses_from_the_shell():
    import subprocess
    import sys

    p = subprocess.run(
        [sys.executable, "-m", "cve_triage.reconcile"],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "DATABASE_URL": "", "PGUSER": "", "PGPASSWORD": ""},
    )
    assert p.returncode == 2 and "refusing to run" in p.stderr and p.stdout == ""


# ---------------------------------------------------------------- Postgres as cve_agent

pg = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")


@pytest.fixture
def pgstore():
    from cve_triage.db import PostgresStore

    store = PostgresStore(DSN)
    try:
        with store.conn.transaction(force_rollback=True):
            yield store
    finally:
        store.close()


def as_agent(conn):
    with conn.cursor() as cur:
        cur.execute("SET LOCAL ROLE cve_agent")


def seed(store):
    from cve_triage.normalize import normalize

    run_id = store.start_run(NOW, NOW)
    store.save_cves([(normalize(fx.TOMCAT), fx.TOMCAT)])
    return run_id


@pg
def test_agent_can_append_and_read_events_but_not_change_them(pgstore):
    conn = pgstore.conn
    as_agent(conn)
    run_id = seed(pgstore)
    ev = {**dict(zip(("cve_id", "host_id"), TOMCAT)), "event": "retired"}
    assert pgstore.save_finding_events(run_id, [{**ev, "reason": "not_affected"}]) == 1
    with conn.cursor() as cur:
        cur.execute(
            "SELECT event, reason, detail FROM cve.finding_events WHERE run_id = %s",
            (run_id,),
        )
        assert cur.fetchall() == [("retired", "not_affected", {})]
    for sql in (
        "UPDATE cve.finding_events SET reason = 'host_removed' WHERE run_id = %s",
        "DELETE FROM cve.finding_events WHERE run_id = %s",
        "TRUNCATE cve.finding_events",
    ):
        with (
            pytest.raises(Exception, match="permission denied"),
            conn.transaction(),
            conn.cursor() as cur,
        ):
            cur.execute(sql, (run_id,) if "%s" in sql else None)
    # the owner is stopped by the triggers
    with conn.cursor() as cur:
        cur.execute("RESET ROLE")
    for sql in (
        "UPDATE cve.finding_events SET reason = 'host_removed' WHERE run_id = %s",
        "DELETE FROM cve.finding_events WHERE run_id = %s",
        "TRUNCATE cve.finding_events",
    ):
        with (
            pytest.raises(Exception, match="cve.finding_events is append-only"),
            conn.transaction(),
            conn.cursor() as cur,
        ):
            cur.execute(sql, (run_id,) if "%s" in sql else None)


@pg
def test_least_privilege_checks_the_finding_events_trigger(pgstore):
    from cve_triage.db import require_least_privilege

    conn = pgstore.conn
    with pytest.raises(SystemExit):  # the test DSN is the owner
        require_least_privilege(conn)
    with conn.transaction(force_rollback=True):
        as_agent(conn)
        assert require_least_privilege(conn) == "cve_agent"
    with conn.transaction(force_rollback=True):
        with conn.cursor() as cur:
            cur.execute(
                "ALTER TABLE cve.finding_events DISABLE TRIGGER finding_events_append_only"
            )
        as_agent(conn)
        with pytest.raises(SystemExit, match="finding_events_append_only"):
            require_least_privilege(conn)


@pg
def test_findings_as_of_status_rules(pgstore):
    conn = pgstore.conn
    as_agent(conn)
    seed(pgstore)
    r1, r2, r3 = (pgstore.start_run(NOW, NOW) for _ in range(3))
    t0 = datetime(2020, 1, 1, tzinfo=UTC)
    t = lambda h: t0 + timedelta(hours=h)

    def analysis(run_id, at):
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO cve.analyses (run_id, cve_id, host_id, rule_priority, final_priority,
                       rationale, guard_result, evidence, created_at)
                   VALUES (%s, %s, %s, 'P1', 'P1', 'x', 'passed', '{"route": "llm"}', %s)""",
                (run_id, *TOMCAT, at),
            )

    def event(run_id, kind, reason, at):
        """As the owner: since 008 the agent may not set created_at."""
        with conn.cursor() as cur:
            cur.execute("RESET ROLE")
            cur.execute(
                """INSERT INTO cve.finding_events (run_id, cve_id, host_id, event, reason, created_at)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                (run_id, *TOMCAT, kind, reason, at),
            )
        as_agent(conn)

    def state(at):
        with conn.cursor() as cur:
            cur.execute(
                "SELECT status, retire_reason, deferred, route FROM cve.findings_as_of(%s) "
                "WHERE cve_id = %s AND host_id = %s",
                (at, *TOMCAT),
            )
            return cur.fetchone()

    analysis(r1, t(1))
    event(r2, "retired", "not_affected", t(2))
    assert state(t(0)) is None  # nothing before the first analysis
    assert state(t(1.5)) == ("open", None, False, "llm")  # as_of cut-off
    assert state(t(3)) == ("retired", "not_affected", False, "llm")
    analysis(r3, t(4))  # a newer analysis overrides the older retired event
    assert state(t(3)) == ("retired", "not_affected", False, "llm")
    assert state(t(5)) == ("open", None, False, "llm")
    with conn.cursor() as cur:  # the view is the function at the current time
        cur.execute(
            "SELECT status FROM cve.current_findings WHERE cve_id = %s AND host_id = %s",
            TOMCAT,
        )
        assert cur.fetchone() == ("open",)


@pg
def test_daily_run_backlog_and_weekly_read_the_current_state(pgstore, tmp_path):
    conn = pgstore.conn
    as_agent(conn)
    inv = inventory(tmp_path)

    def run(inv, records=(), start="2020-01-01", end="2020-01-08", **kw):
        return triage.run(
            pgstore,
            inv,
            lambda a, b: iter([list(records)]),
            assessor=FakeAssessor(),
            embedder=embed,
            start_override=start + "T00:00:00",
            end_override=end + "T00:00:00",
            settings=kw,
        )

    def mine(rows):
        return [k for k in keys(rows) if k in {TOMCAT, DC, VC, FW}]

    run(inv, fx.ALL, cap=2)
    assert mine(pgstore.deferred_backlog()) == DEFERRED
    # dc-ad-01 leaves the estate on a quiet NVD day
    s = run(
        inventory(tmp_path, drop_host("dc-ad-01")), start="2020-01-08", end="2020-01-09"
    )
    assert s["reconcile"]["retired"]["host_removed"] == 1
    assert mine(pgstore.deferred_backlog()) == [FW, VC]
    # fw-edge-01 is gone too when the backlog pass runs: retired on the way, cap filled
    no_fw = inventory(
        tmp_path,
        lambda h, d: (drop_host("dc-ad-01")(h, d), drop_host("fw-edge-01")(h, d)),
    )
    b = triage.run(
        pgstore,
        no_fw,
        assessor=FakeAssessor(),
        embedder=embed,
        source=triage.SOURCE_DEFERRED,
        deferred_cap=1,
    )
    assert b["backlog"]["retired"] >= 1 and mine(pgstore.deferred_backlog()) == []
    with conn.cursor() as cur:
        cur.execute(
            "SELECT host_id, event, reason, run_id FROM cve.finding_events "
            "WHERE cve_id IN ('CVE-2026-1008', 'CVE-2026-1005') ORDER BY id"
        )
        assert cur.fetchall() == [
            ("dc-ad-01", "retired", "host_removed", s["run_id"]),
            ("fw-edge-01", "retired", "host_removed", b["run_id"]),
        ]
    # dc-ad-01 is back (fw-edge-01 stays gone): reopened and assessed as new
    s = run(
        inventory(tmp_path, drop_host("fw-edge-01")),
        start="2020-01-09",
        end="2020-01-10",
    )
    assert s["reconcile"]["reopened"] >= 1 and DC in assessed_pg(conn, s["run_id"])
    assert pgstore.latest_fingerprints([DC])[DC]["result"] == "affected"
    # dc-ad-01 leaves and comes back, and the run that reopens it fails before assessing it
    gone = inventory(
        tmp_path,
        lambda h, d: (drop_host("dc-ad-01")(h, d), drop_host("fw-edge-01")(h, d)),
    )
    run(gone, start="2020-01-10", end="2020-01-11")
    back = inventory(tmp_path, drop_host("fw-edge-01"))

    def crash(texts):
        raise RuntimeError("embedding model crashed")

    with pytest.raises(RuntimeError):
        triage.run(
            pgstore,
            back,
            lambda a, b: iter([[]]),
            assessor=FakeAssessor(),
            embedder=crash,
            start_override="2020-01-11T00:00:00",
            end_override="2020-01-12T00:00:00",
        )
    assert DC not in pgstore.latest_fingerprints([DC])  # reopened, not assessed
    s = run(back, start="2020-01-11", end="2020-01-12")
    assert DC in assessed_pg(conn, s["run_id"]) and s["reconcile"]["reopened"] == 0
    assert DC in pgstore.latest_fingerprints([DC])
    # weekly: open = current state; the retired fw-edge-01 pair is not open
    d = weekly.load(conn, datetime.now(UTC) + timedelta(minutes=1), days=7)
    open_keys = {(r["cve_id"], r["host_id"]) for r in d["open"]}
    assert DC in open_keys and TOMCAT in open_keys and FW not in open_keys
    st = weekly.stats(d)
    assert st["retired"] >= 2 and st["reopened"] >= 1


def assessed_pg(conn, run_id):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT cve_id, host_id FROM cve.analyses WHERE run_id = %s", (run_id,)
        )
        return set(cur.fetchall())


def test_reconcile_plan_is_small_and_batched(base, tmp_path):
    """Records are read in batches; the plan keeps no raw NVD JSON."""
    store, _ = base
    calls = []
    real = store.cve_records

    def spy(ids):
        calls.append(list(ids))
        return real(ids)

    store.cve_records = spy
    p = reconcile.plan(store, inventory(tmp_path, set_fact("dc-ad-01", zone="dmz")), 2)
    assert [len(c) for c in calls] == [2, 2, 1]
    assert p.reassess == [DC] and set(p.cves) == {DC[0]}
    assert all(isinstance(n, NormalizedCve) for n in p.cves.values())  # no raw JSON
