"""PROJ-22 (note C8): a pair whose software changed is assessed once more by the daily run.

The fixture estate moves web-ob-01 from Tomcat 9.0.80 to 9.0.81: still affected by CVE-2026-1001,
same CVSS, KEV and host facts, so the fingerprint stays the same."""

import json

import fixtures as fx
import pytest
from test_decide import TOMCAT, _argv, run
from test_deferred import DEFERRED, keys
from test_reconcile import (  # noqa: F401  (base is a fixture)
    assessed,
    base,
    day,
    events,
    inventory,
    set_fact,
    tomcat_past_fix,
)

from cve_triage import reconcile
from cve_triage.db import MemoryStore

OLD = "cpe:2.3:a:apache:tomcat:9.0.80:*:*:*:*:*:*:*"
NEW = "cpe:2.3:a:apache:tomcat:9.0.81:*:*:*:*:*:*:*"


def tomcat_update(hosts, _doc):
    hosts["web-ob-01"]["software"][0]["cpe"] = NEW


def both(*edits):
    def edit(hosts, doc):
        for e in edits:
            e(hosts, doc)

    return edit


@pytest.fixture
def updated(tmp_path):
    return inventory(tmp_path, tomcat_update, name="updated.yaml")


@pytest.mark.parametrize("records", [(), fx.ALL], ids=["quiet-day", "in-nvd-window"])
def test_changed_software_is_assessed_once(base, updated, capsys, records):  # noqa: F811
    store, _ = base
    rc, _, err = run(capsys, _argv(), store, updated)
    assert rc == 2 and err == (
        "refusing: the software of web-ob-01 changed after the last analysis "
        f"(cve.analyses#1 names {OLD}); run the triage first\n"
    )
    s, llm = day(store, updated, records)
    assert llm.calls == [[TOMCAT]] and assessed(store, s["run_id"]) == {TOMCAT}
    assert s["reconcile"] == {**reconcile.empty_counts(5), "software_changed": 1}
    assert s["assessment"]["host_changed"] == 0 and events(store) == []
    new = store.analyses[-1]
    assert new["evidence"]["cpes"] == [NEW]
    assert (
        new["evidence"]["fingerprint"] == store.analyses[0]["evidence"]["fingerprint"]
    )
    assert "Current state" not in s["digest"]  # the digest line does not show the count
    s, llm = day(store, updated, records)  # the day after: nothing
    assert llm.calls == [] and s["stored_analyses"] == 0
    assert s["reconcile"] == reconcile.empty_counts(5)
    assert run(capsys, _argv(), store, updated)[0] == 0


def test_host_and_software_changed_counts_only_as_host_changed(base, tmp_path):  # noqa: F811
    store, _ = base
    changed = inventory(
        tmp_path, both(tomcat_update, set_fact("web-ob-01", criticality="low"))
    )
    s, llm = day(store, changed)
    assert llm.calls == [[TOMCAT]]
    assert (s["reconcile"]["host_changed"], s["reconcile"]["software_changed"]) == (
        1,
        0,
    )


def test_kev_below_p1_and_software_changed_counts_only_as_kev_restored(base, updated):  # noqa: F811
    store, _ = base
    a = store.analyses[0]
    a["final_priority"] = "P2"
    a["evidence"]["fingerprint"]["kev"] = "2026-12-01"
    s, llm = day(store, updated)
    assert llm.calls == [[TOMCAT]]
    assert (s["reconcile"]["kev_restored"], s["reconcile"]["software_changed"]) == (
        1,
        0,
    )


@pytest.mark.parametrize("cpes", ["missing", None, []])
def test_analyses_without_stored_names_cause_no_wave(base, updated, cpes):  # noqa: F811
    store, _ = base
    for a in store.analyses:
        if cpes == "missing":
            a["evidence"].pop("cpes")
        else:
            a["evidence"]["cpes"] = cpes
    s, llm = day(store, updated, fx.ALL)
    assert llm.calls == [] and s["reconcile"] == reconcile.empty_counts(5)


def test_pair_kept_open_by_newer_nvd_data_is_assessed_the_same_day(base, tmp_path):  # noqa: F811
    """The stored record would retire the pair, today's wider range keeps it: it is assessed on
    its new version now, not a day later."""
    store, _ = base
    patched = inventory(tmp_path, tomcat_past_fix)
    widened = fx.cve(
        "CVE-2026-1001",
        fx.conf(fx.node(fx.m("cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*", ee="9.0.90"))),
    )
    s, llm = day(store, patched, [widened])
    assert llm.calls == [[TOMCAT]] and events(store) == []
    assert s["reconcile"]["software_changed"] == 1
    _, llm = day(store, patched)
    assert llm.calls == []


def test_retired_pair_with_changed_software_is_not_counted(base, tmp_path):  # noqa: F811
    store, _ = base
    s, llm = day(store, inventory(tmp_path, tomcat_past_fix))
    assert events(store) == [(*TOMCAT, "retired", "not_affected")]
    assert s["reconcile"]["software_changed"] == 0 and llm.calls == []


def test_same_cap_and_routes_as_every_pair(tmp_path, updated):
    store, inv = MemoryStore(), inventory(tmp_path)
    day(store, inv, fx.ALL)
    s, llm = day(store, updated, cap=0)  # over the cap: deferred, with the new name
    assert llm.calls in ([], [[]]) and s["reconcile"]["software_changed"] == 1
    assert store.analyses[-1]["evidence"]["cpes"] == [NEW]
    assert keys(store.deferred_backlog()) == [TOMCAT]
    s, llm = day(store, updated, cap=0)
    assert s["stored_analyses"] == 0 and s["reconcile"]["software_changed"] == 0
    assert TOMCAT not in DEFERRED


def test_dry_run_names_the_pair(base, updated, capsys):  # noqa: F811
    store, _ = base
    assert reconcile.main(["--dry-run"], store=store, inventory=updated) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["software_changed"] == 1 and report["host_changed"] == 0
    assert report["pairs"] == [
        {
            "action": "reassess",
            "cve_id": TOMCAT[0],
            "host_id": TOMCAT[1],
            "reason": "software_changed",
        }
    ]
