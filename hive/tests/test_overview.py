"""The fifth question: what is urgent, which assets and suppliers are there (PROJ-17)."""

import json
from datetime import timedelta

import pytest
from helpers import World, analysis, event, grant, proposal, run_ask, utc
from sample_hive import NOW, sample_memory

from hive.sources import docs


@pytest.fixture(scope="module")
def memory():
    return sample_memory()


def ask(memory, question):
    code, text = run_ask(memory, question)
    assert code == 0
    return text


def data(memory, question):
    return json.loads(ask(memory, question + " --json"))


def section(text, title):
    return text.split(f"\n## {title}\n")[1].split("\n## ")[0].strip().splitlines()


P1 = "Open P1, known exploited first"


def test_the_sample(memory):
    text = ask(memory, "overview")
    assert text.startswith("Last successful sync: inventory 2027-01-20 12:00 CET, ")
    assert section(text, "Open findings") == [
        "65 P1, 403 P2, 760 P3, 19 P4 open; 15 assets",
        "",
        "16 of 65 open P1 are in CISA KEV; 26 were raised to P1 by the model",
    ]
    assets = section(text, "Assets")
    assert len(assets) == 15
    assert assets[3] == (
        "- ra-gw-01: Remote access server for machine builders and service partners, criticality "
        "critical: 10 P1, 1 P2, 6 P3, 1 P4 open [inventory#ra-gw-01, source]"
    )
    # P1, then P2: scada-01 and ra-gw-01 have 10 P1 each
    assert [x.split(":")[0][2:] for x in assets[:5]] == [
        "fw-ot-01",
        "sw-core-01",
        "scada-01",
        "ra-gw-01",
        "bkp-01",
    ]
    assert section(text, "Suppliers")[3:5] == [
        "- lindtal: Lindtal Remote Services [docs.proposals#12, unconfirmed]",
        "- nordhang: Nordhang Press Systems [docs.releases#1, approved]",
    ]
    assert len(section(text, "Suppliers")) == 6


def test_the_totals_are_the_sum_of_the_assets(memory):
    answer = data(memory, "overview")["answer"]
    for priority, total in {"P1": 65, "P2": 403, "P3": 760, "P4": 19}.items():
        assert answer["open"][priority] == total
        assert sum(a["open"][priority] for a in answer["assets"]) == total


def test_every_asset_has_the_counts_of_its_own_answer(memory):
    for a in data(memory, "overview")["answer"]["assets"]:
        own = data(memory, f"asset {a['asset']}")["answer"]["findings"]["open"]
        assert own == a["open"]


def test_at_most_30_p1_and_all_in_json(memory):
    text = ask(memory, "overview")
    lines = section(text, P1)
    assert len(lines) == 31
    assert lines[0] == (
        "- CVE-2026-145705 on bkp-01: CVSS 7.5, in CISA KEV since 2026-12-16 "
        "[cve.cves#CVE-2026-145705, source]; P1 by the rule, guard passed "
        "[cve.analyses#1124, unconfirmed]"
    )
    assert lines[-1] == (
        "- and 35 more, not shown here; `about_asset` (or `ask asset`) shows every open P1 of one asset"
    )
    listed = data(memory, "overview")["answer"]["open_p1"]
    assert len(listed) == 65
    assert "recommended_action" not in json.dumps(listed)


@pytest.mark.parametrize(("count", "more"), [(30, False), (31, True)])
def test_the_limit_of_30(count, more):
    w = World()
    w.analyses = [
        analysis(n, 1, cve_id=f"CVE-2026-{1000 + n}", final_priority="P1")
        for n in range(1, count + 1)
    ]
    w.sync()
    lines = section(w.ask("overview"), P1)
    assert len([x for x in lines if x.startswith("- CVE-")]) == 30
    assert ("- and 1 more, not shown here; " in "\n".join(lines)) == more


def test_no_findings_is_zeros_and_not_silence():
    w = World()
    w.hosts = [{"id": "asset-1", "role": "PLC", "criticality": "high", "software": []}]
    w.sync()
    text = w.ask("overview")
    assert section(text, "Assets") == [
        "- asset-1: PLC, criticality high: 0 P1, 0 P2, 0 P3, 0 P4 open [inventory#asset-1, source]"
    ]
    assert section(text, "Open findings") == ["0 P1, 0 P2, 0 P3, 0 P4 open; 1 asset"]
    assert section(text, P1) == ["none"] and section(text, "Suppliers") == ["none"]


def test_an_empty_memory_is_not_nothing_open():
    code, text = run_ask(World().store, "overview")
    assert code == 3 and text.endswith("# Overview\n\nnot found in the memory\n")


def test_retired_findings_do_not_count():
    w = World()
    w.analyses = [analysis(1, 1, final_priority="P1")]
    w.events = [event(1, "retired", "not_affected", run_id=2)]
    w.sync()
    text = w.ask("overview")
    assert section(text, "Assets") == [
        "- asset-1: properties not known at that time: 0 P1, 0 P2, 0 P3, 0 P4 open"
    ]
    assert section(text, P1) == ["none"]


# ---------------------------------------------------------------- settled details 6 to 8


def test_properties_not_known_at_that_time(memory):
    text = ask(memory, "overview --as-of 2026-12-22T13:00Z")
    assert "\nAs known at 2026-12-22 14:00 CET.\n" in text
    assets = section(text, "Assets")
    assert assets[0] == (
        "- fw-ot-01: properties not known at that time: 18 P1, 11 P2, 40 P3, 2 P4 open"
    )
    assert "properties hidden" not in text
    assert section(text, "Suppliers") == ["none"]  # no document was read yet


def test_properties_hidden_by_the_filter(memory):
    text = ask(memory, "overview --tier approved")
    assert "\nOnly approved facts. Hidden: 1336.\n" in text
    assert section(text, "Open findings") == [
        "1 P1, 0 P2, 0 P3, 0 P4 open among the facts shown; 1 asset",
        "",
        (
            "KEV date not known or hidden for 1 of 1 open P1; 0 were raised to P1 by the model "
            "among the facts shown"
        ),
    ]
    # the other 14 assets have no approved fact here and are not listed
    assert section(text, "Assets") == [
        "- bkp-01: properties hidden: 1 P1, 0 P2, 0 P3, 0 P4 open among the facts shown"
    ]
    assert section(text, "Suppliers") == [
        "- nordhang: Nordhang Press Systems [docs.releases#1, approved]"
    ]


def test_hidden_and_not_known_together():
    """No properties are stored: the filter did not hide them."""
    w = World()
    w.analyses = [analysis(1, 1), analysis(2, 1, host_id="asset-2", model="rule-only")]
    w.sync()
    text = w.ask("overview --tier source")
    assert section(text, "Assets") == [
        "- asset-2: properties not known at that time: 0 P1, 1 P2, 0 P3, 0 P4 open among the facts shown"
    ]
    assert "Hidden: 1.\n" in text


def test_everything_hidden_says_so():
    w = World()
    w.analyses = [analysis(1, 1)]
    w.sync()
    text = w.ask("overview --tier approved")
    assert "Hidden: 1.\n" in text
    for title in ("Assets", P1, "Suppliers"):
        assert section(text, title)[0].startswith("none")


def test_the_filter_never_shows_an_older_confirmed_state():
    w = World()
    w.analyses = [
        analysis(1, 1, model="rule-only", final_priority="P1"),
        analysis(2, 2, final_priority="P3"),
    ]
    w.sync()
    assert "P1 CVE" not in w.ask("overview --tier source")
    assert w.data("overview --tier source")["answer"]["open"]["P1"] == 0


def test_a_removed_asset_keeps_its_last_properties():
    w = World()
    w.hosts = [{"id": "asset-1", "role": "PLC", "criticality": "high", "software": []}]
    w.sync()
    w.hosts = []
    w.sync()
    assert "- asset-1: PLC, criticality high: " in w.ask("overview")


def test_suppliers_come_from_facts():
    w = World()
    w.docs = docs.DocsRows(
        proposals=[
            proposal(1),
            grant(2, "2027-01-21T09:00", "2027-01-21T10:00"),
            proposal(3, sender="Nobody Known"),
        ],
        releases=[docs.ReleaseRow(1, 2, utc(2027, 1, 18, 9))],
    )
    w.sync()
    lines = section(w.ask("overview"), "Suppliers")
    # the newest fact that names it is the release
    assert lines[0] == "- lindtal: Lindtal Remote Services [docs.releases#1, approved]"
    assert lines[1].startswith("- unmatched-")
    assert lines[1].endswith(": Nobody Known [docs.proposals#3, unconfirmed]")
    before = w.ask("overview --as-of 2027-01-15T00:00Z")
    assert section(before, "Suppliers")[0] == (
        "- lindtal: Lindtal Remote Services [docs.proposals#2, unconfirmed]"
    )


def test_old_data_is_said(memory):
    text = run_ask(memory, "overview", NOW + timedelta(hours=27))[1]
    assert "**Old data:** no successful sync in the last 26 hours for " in text
