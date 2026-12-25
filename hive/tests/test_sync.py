"""The sync: loading twice, sources that change in place, several sessions, open and retired, trust tiers
over time, one source down, the consistency check, the dry run."""

import io
from dataclasses import replace
from datetime import date, timedelta

import pytest
from helpers import World, analysis, cve_row, event, grant, proposal, run_ask, utc
from sample_hive import NOW, SUPPLIERS, SamplePlant, sample_memory, sample_plant, sync

from hive import times
from hive.facts import Entity
from hive.memory import MemoryStore
from hive.sources import docs
from hive.sync import differences, print_counts
from hive.text import contains_url

LATER = NOW + timedelta(days=1)


# ---------------------------------------------------------------- what is new


def test_loading_the_sample_twice_adds_nothing():
    memory = sample_memory()
    before = dict(memory.rows)
    assert len(before) == 3320
    result = sync(memory, LATER)
    assert result.exit_code == 0 and memory.rows == before
    assert {s: (r.read.total(), r.new.total()) for s, r in result.sources.items()} == {
        "inventory": (15, 0),
        "docs": (48, 0),
        "cve": (3254, 0),
        "news": (3, 0),
    }


def test_a_changed_cvss_adds_one_fact_and_keeps_the_old_one():
    w = World()
    w.analyses, w.cves = [analysis(1, 1)], [cve_row(7.5)]
    w.sync()
    w.cves = [cve_row(9.1, updated_at=utc(2027, 1, 21, 5))]
    result = w.sync(LATER)
    assert result.sources["cve"].new == {"has_properties": 1}
    assert [f.value["cvss"] for f in w.of("has_properties")] == [7.5, 9.1]
    assert "CVSS 9.1" in w.ask("cve CVE-2026-1001", LATER)
    assert "CVSS 7.5" in w.ask("cve CVE-2026-1001 --as-of 2027-01-20T12:00Z", LATER)


def test_in_place_a_new_time_with_the_same_content_adds_nothing():
    w = World()
    w.analyses, w.cves = [analysis(1, 1)], [cve_row(7.5)]
    w.hosts = [{"id": "asset-1", "role": "PLC", "software": []}]
    w.sync()
    count = len(w.facts)
    w.cves = [cve_row(7.5, updated_at=utc(2027, 1, 21, 5))]
    w.sync(LATER)
    assert len(w.facts) == count


def test_in_place_a_b_a_gives_three_facts():
    w = World()
    w.analyses = [analysis(1, 1)]
    for day, (cvss, role) in enumerate([(7.5, "A"), (9.1, "B"), (7.5, "A")]):
        w.cves = [cve_row(cvss, updated_at=utc(2027, 1, 18 + day, 5))]
        w.hosts = [{"id": "asset-1", "role": role, "software": []}]
        for _ in range(2):  # the second sync of a day adds nothing
            w.sync(utc(2027, 1, 18 + day, 7))
    found = w.of("has_properties")
    assert [f.value["cvss"] for f in found if "cvss" in f.value] == [7.5, 9.1, 7.5]
    assert [f.value["role"] for f in found if "role" in f.value] == ["A", "B", "A"]
    assert "CVSS 7.5" in w.ask("cve CVE-2026-1001")
    assert "- role: B [" in w.ask("asset asset-1 --as-of 2027-01-19T08:00Z")


def test_an_asset_that_leaves_the_inventory_keeps_its_last_properties():
    w = World()
    w.hosts = [{"id": "asset-1", "role": "PLC", "software": []}]
    w.sync()
    w.hosts = []
    w.sync(LATER)
    assert "- role: PLC [inventory#asset-1, source]" in w.ask("asset asset-1", LATER)


def test_two_released_sessions_stay_visible():
    w = World()
    w.docs = docs.DocsRows(
        proposals=[
            grant(1, "2027-01-22T09:00", "2027-01-22T11:00"),
            grant(2, "2027-01-20T11:00", "2027-01-20T13:00"),
            grant(3, "2027-01-19T08:00", "2027-01-19T09:00"),
        ],
        releases=[
            docs.ReleaseRow(i, i, utc(2027, 1, 18, 10 + i, 0)) for i in (1, 2, 3)
        ],
    )
    w.sync()
    for question in ("asset asset-1", "supplier lindtal"):
        found = w.data(question)["answer"]["access_granted"]
        assert [(a["source"], a["session"], a["tier"]) for a in found] == [
            ("docs.releases#3", "past", "approved"),
            ("docs.releases#2", "current", "approved"),
            ("docs.releases#1", "upcoming", "approved"),
        ]


# ---------------------------------------------------------------- newest, open, retired


def test_the_higher_row_number_wins_at_the_same_time():
    w = World()
    at = utc(2027, 1, 10, 6)
    w.analyses = [
        analysis(9, 1, created_at=at, final_priority="P3"),
        analysis(10, 1, created_at=at, final_priority="P1"),
    ]
    assert w.sync().consistency == "passed"
    assert "- P1 CVE-2026-1001" in w.ask("asset asset-1")


@pytest.mark.parametrize(
    ("analyses", "events", "state"),
    [
        ([1], [("retired", 2)], "retired"),
        ([1, 3], [("retired", 2)], "open"),  # assessed again after it was retired
        ([1], [("retired", 2), ("reopened", 3)], "open"),
        ([1], [("retired", 2), ("reopened", 3), ("retired", 4)], "retired"),
        ([2], [("retired", 2)], "open"),  # same run: the analysis came after the event
    ],
)
def test_open_or_retired_as_in_current_findings(analyses, events, state):
    w = World()
    w.analyses = [analysis(run, run) for run in analyses]
    w.events = [
        event(
            run, name, "host_removed", run_id=run, created_at=utc(2027, 1, 10, 7, run)
        )
        for name, run in events
    ]
    assert w.sync().consistency == "passed"
    (found,) = w.data("asset asset-1")["answer"]["findings"]["list"]
    assert found["state"] == state
    assert ("1 retired" in w.ask("asset asset-1")) == (state == "retired")


def test_as_of_shows_the_older_priority():
    memory = sample_memory()
    before = run_ask(memory, "cve CVE-2025-22226 --as-of 2026-12-22T13:00Z")[1]
    after = run_ask(memory, "cve CVE-2025-22226 --as-of 2026-12-22T17:00Z")[1]
    assert "- P2 CVE-2025-22226 on srv-virt-01" in before
    assert "[cve.analyses#254, " in before and "#1174" not in before
    assert "- P1 CVE-2025-22226 on srv-virt-01" in after
    assert "[cve.analyses#1174, " in after and "#254" not in after


# ---------------------------------------------------------------- trust tiers


def _tiers(memory, question):
    import json

    found = json.loads(run_ask(memory, f"{question} --json")[1])["answer"]
    return {f["object"]["key"]: f["tier"] for f in found["findings"]["list"]}


def test_an_approval_counts_from_its_own_time():
    memory, question = sample_memory(), "cve CVE-2024-40711 --as-of 2026-12-22T"
    assert _tiers(memory, question + "17:00Z") == {"bkp-01": "unconfirmed"}
    assert _tiers(memory, question + "17:15Z") == {"bkp-01": "approved"}


def test_the_tier_looks_at_every_approval_of_the_pair():
    w = World()
    w.analyses = [analysis(1, 1), analysis(2, 2)]
    w.events = [
        event(1, "decision", "analysis_approved", actor="demo: A", analysis_id=2),
        event(2, "decision", "analysis_approved", actor="demo: A", analysis_id=1),
    ]
    w.sync()
    assert _tiers(w.store, "cve CVE-2026-1001") == {"asset-1": "approved"}


def test_an_approval_of_an_older_analysis_does_not_cover_the_new_one():
    w = World()
    w.analyses = [analysis(1, 1), analysis(2, 2)]
    w.events = [
        event(1, "decision", "analysis_approved", actor="demo: A", analysis_id=1)
    ]
    w.sync()
    assert _tiers(w.store, "cve CVE-2026-1001") == {"asset-1": "unconfirmed"}


@pytest.mark.parametrize(("approved", "tier"), [(False, "source"), (True, "approved")])
def test_a_rule_only_analysis_as_in_analysis_tiers(approved, tier):
    w = World()
    w.analyses = [analysis(1, 1, model="rule-only")]
    if approved:
        w.events = [
            event(1, "decision", "analysis_approved", actor="demo: A", analysis_id=1)
        ]
    w.sync()
    assert _tiers(w.store, "cve CVE-2026-1001") == {"asset-1": tier}


@pytest.mark.parametrize(
    ("verdict", "tier"), [("approve", "approved"), ("reject", "unconfirmed")]
)
def test_only_an_approval_lifts_the_facts_of_a_proposal(verdict, tier):
    w = World()
    decided = utc(2027, 1, 13, 9)
    w.docs = docs.DocsRows(
        proposals=[proposal(1)], decisions=[docs.DecisionRow(1, 1, verdict, decided)]
    )
    w.sync()
    (d,) = w.data("asset asset-1")["answer"]["documents"]
    assert (d["properties"]["tier"], d["sent_by"]["tier"]) == (tier, tier)
    assert [n["tier"] for n in d["names"]] == ["source"]
    assert (d["decision"]["value"]["decision"], d["decision"]["tier"]) == (
        verdict,
        "approved",
    )
    (d,) = w.data("asset asset-1 --as-of 2027-01-13T08:59Z")["answer"]["documents"]
    assert d["properties"]["tier"] == "unconfirmed" and d["decision"] is None


# ---------------------------------------------------------------- failures and the check


def test_one_source_down_the_others_load():
    w = World()
    w.docs = docs.DocsRows(proposals=[proposal(1)])
    w.analyses, w.cves = [analysis(1, 1)], [cve_row()]
    first = NOW - timedelta(days=2)
    assert w.sync(first).exit_code == 0
    w.docs = ConnectionError("no route to host")
    w.analyses.append(analysis(2, 2))
    result = w.sync()
    assert result.exit_code == 1 and result.consistency == "passed"
    assert {s: r.ok for s, r in result.sources.items()} == {
        "inventory": True,
        "docs": False,
        "cve": True,
        "news": True,
    }
    assert result.sources["cve"].new == {"assessed_on": 1, "priority_reason": 1}
    run = w.store.runs[-1]
    assert (run["status"], run["error"]) == ("failed", "docs: ConnectionError")
    text = w.ask("asset asset-1")
    assert text.startswith(
        "Last successful sync: inventory 2027-01-20 12:00 CET, docs 2027-01-18 12:00 CET, "
        "cve 2027-01-20 12:00 CET, news 2027-01-20 12:00 CET\n"
        "**Old data:** no successful sync in the last 26 hours for docs\n"
    )


def test_plant_down_the_check_did_not_run():
    w = World()
    w.plant_down = TimeoutError()
    result = w.sync()
    assert (result.exit_code, result.consistency) == (1, "not run")
    assert w.store.runs[-1]["consistency"] == "not run"


class Drifted(SamplePlant):
    """The source says something else than the rows that were read."""

    def current_findings(self):
        found = super().current_findings()
        for pair in sorted(found)[:12]:
            found[pair] = ("P1", "retired")
        return found


def test_a_difference_fails_the_run_and_names_ten_pairs(capsys):
    from contextlib import nullcontext

    plant, store = sample_plant(), MemoryStore()
    rows = (plant.analysis_rows, plant.event_rows, plant.cve_rows)
    result = sync(store, cve=lambda: nullcontext(Drifted(*rows)))
    assert (result.exit_code, result.consistency) == (1, "failed")
    assert len(result.differences) == 12
    run = store.runs[-1]
    assert (run["status"], run["consistency"]) == ("failed", "failed")
    assert run["error"].startswith("consistency check: 12 pairs differ: CVE-2018-7842 ")
    assert run["error"].count(": memory ") == 10
    assert "CVE-2018-7842 on plc-util-01: memory P1 open, source P1 retired" in (
        capsys.readouterr().err
    )
    assert len(store.findings()) == 1247  # the facts stay
    assert store.last_syncs()["cve"] is None and store.last_syncs()["news"] == NOW


def test_differences_in_both_directions():
    p1, p2 = ("CVE-2026-1", "a"), ("CVE-2026-2", "b")
    assert differences({p1: ("P1", "open")}, {p2: ("P2", "retired")}) == [
        "CVE-2026-1 on a: memory P1 open, source missing",
        "CVE-2026-2 on b: memory missing, source P2 retired",
    ]
    assert differences({p1: ("P1", "open")}, {p1: ("P1", "open")}) == []


def test_a_crash_outside_a_source_still_ends_the_run():
    w = World()
    w.hosts = [{"id": "asset-1", "role": "PLC", "software": []}]

    class Stopped(MemoryStore):
        def save(self, *args):
            raise KeyboardInterrupt

    w.store = Stopped()
    with pytest.raises(KeyboardInterrupt):
        w.sync()
    assert w.store.runs[-1]["status"] == "failed"


def test_counts_per_source_and_predicate():
    memory = sample_memory()
    result = sync(MemoryStore(memory.rows.items()))
    out = io.StringIO()
    print_counts(result, out)
    assert out.getvalue().splitlines() == [
        "Dry run: nothing is written.",
        "",
        "| Source | Predicate | Read | New |",
        "|---|---|---|---|",
        "| inventory | has_properties | 15 | 0 |",
        "| docs | access_granted | 1 | 0 |",
        "| docs | decided | 2 | 0 |",
        "| docs | has_properties | 16 | 0 |",
        "| docs | names | 16 | 0 |",
        "| docs | sent_by | 13 | 0 |",
        "| cve | analysis_approved | 1 | 0 |",
        "| cve | assessed_on | 1250 | 0 |",
        "| cve | has_properties | 752 | 0 |",
        "| cve | priority_reason | 1250 | 0 |",
        "| cve | risk_decision | 1 | 0 |",
        "| news | has_properties | 2 | 0 |",
        "| news | names | 1 | 0 |",
        "",
        "Consistency check: passed",
    ]


def test_no_stored_action_has_a_url():
    actions = [
        f.value["recommended_action"]
        for f in sample_memory().rows.values()
        if f.predicate == "assessed_on"
    ]
    assert not any(contains_url(a) for a in actions)


def test_the_day_of_the_clock_change_has_its_own_end():
    assert times.day_end(date(2027, 3, 28)).isoformat() == "2027-03-28T23:59:59+02:00"
    assert replace(SUPPLIERS).key("Kelvaro Messtechnik") == "kelvaro"
    assert Entity("asset", "a") == Entity("asset", "a")
