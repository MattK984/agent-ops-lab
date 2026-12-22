"""PROJ-12 (Q-2.5-03): a CVE in CISA KEV stays P1: guard, eval target, prompts, and the repair of
pairs already stored below P1 (reconcile, both stores, digest, dry run).

Offline with MemoryStore and a fake model; the Postgres test needs TEST_DATABASE_URL.
"""

import copy
import json
from datetime import datetime
from types import SimpleNamespace

import fixtures as fx
import pytest
from test_checkpoint_b import FakeAssessor, embed
from test_decisions_pg import DSN, as_agent, pgstore  # noqa: F401  (fixture)
from test_plant_estate import PLANT, firmware
from test_reconcile import (
    TOMCAT,
    day,
    drop_host,
    events,
    inventory,
    pages,
    set_fact,
    snapshot,
)

from cve_triage import reconcile, triage
from cve_triage.assess import BANK, OT
from cve_triage.db import MemoryStore
from cve_triage.evals.cases import load_frozen
from cve_triage.evals.run import make_target
from cve_triage.matcher import Inventory
from cve_triage.normalize import normalize
from cve_triage.priority import CORRECTED, PASSED, REJECTED, URL_REASON, guard

KEV_REASONS = [
    "CVE is in CISA KEV: never lowered below P1",
    "reset to rule priority P1",
]
KEV_RULE = (
    "- Never lower a CVE that is in CISA KEV (kev_added is set): it stays P1, "
    "whatever controls the host has.\n"
)
SSH = ("CVE-2026-1002", "pay-gw-01")  # in KEV
SWITCH = ("CVE-2026-3001", "sw-cell-01")
SWITCH_FLAW = {
    **firmware("scalance_xc208_firmware", "4.3", ["scalance_xc208"]),
    "cisaExploitAdd": "2026-11-19",
}

# ---------------------------------------------------------------- guard


def check(prio, kev=True, rule="P1", **kw):
    fields = {
        "cve_id": "CVE-2026-1",
        "host_id": "h",
        "priority": prio,
        "rationale": "Because.",
        "recommended_action": "Patch it.",
        "cited_fields": [],
        "compensating_control": "WAF",
        **kw,
    }
    r = guard(
        cve_id="CVE-2026-1",
        host_id="h",
        rule=rule,
        controls=["WAF"],
        output=SimpleNamespace(**fields),
        kev=kev,
        input_fields={"zone"},
    )
    return r.final_priority, r.result, r.needs_review, r.reasons


@pytest.mark.parametrize("prio", ["P2", "P3", "P4"])
@pytest.mark.parametrize("control", ["WAF", None, "not listed"])
def test_guard_resets_any_lowering_of_a_kev_pair(prio, control):
    got = check(prio, compensating_control=control)
    assert got == ("P1", CORRECTED, False, KEV_REASONS)


def test_guard_kev_agreeing_passes():
    assert check("P1") == ("P1", PASSED, False, ["agrees with rule floor"])


def test_guard_kev_keeps_the_flag_only_checks():
    got = check("P2", recommended_action="Get https://x.example/fix")
    assert got == ("P1", CORRECTED, True, [*KEV_REASONS, URL_REASON])
    got = check("P2", cited_fields=["made_up"])
    unknown = "cited_fields not in the input: made_up"
    assert got == ("P1", CORRECTED, True, [*KEV_REASONS, unknown])


@pytest.mark.parametrize(
    "bad",
    [{"host_id": "other"}, {"rationale": " "}, {"rationale": "See CVE-2020-12345."}],
)
def test_guard_kev_rejects_first(bad):
    final, result, review, reasons = check("P2", **bad)
    assert (final, result, review) == ("P1", REJECTED, True)
    assert KEV_REASONS[0] not in reasons


def test_guard_without_kev_is_unchanged():
    lowered = ["lowered one level citing control: WAF"]
    assert check("P2", kev=False) == ("P2", PASSED, False, lowered)
    clamped = ["lowered P1 -> P3 exceeds one level", "clamped to P2"]
    assert check("P3", kev=False) == ("P2", CORRECTED, False, clamped)


def test_eval_target_passes_the_kev_fact():
    line = next(c for c in load_frozen() if c["case_id"] == "c10")
    inputs = copy.deepcopy(line["inputs"])
    control = inputs["controls"][0]
    llm = FakeAssessor(lambda c: {"priority": "P2", "compensating_control": control})
    out = make_target("model-recall", llm)(inputs)
    assert (out["final_priority"], out["guard_result"]) == ("P1", CORRECTED)
    assert (out["model_priority"], out["guard_reasons"]) == ("P2", KEV_REASONS)
    inputs["cve"]["kev_added"] = None
    out = make_target("model-recall", llm)(inputs)
    assert (out["final_priority"], out["guard_result"]) == ("P2", PASSED)


# ---------------------------------------------------------------- prompts


@pytest.mark.parametrize(
    ("profile", "version"), [(BANK, "assess-v4"), (OT, "assess-ot-v2")]
)
def test_prompt_states_the_rule_after_the_lowering_rule(profile, version):
    assert profile.prompt_version == version
    before, after = profile.system_prompt.split(KEV_RULE)
    assert before.splitlines()[-1].startswith("- You may LOWER it by at most ONE level")
    assert after.startswith("- Use only the facts given.")


# ---------------------------------------------------------------- repair of stored rows


def store_below_p1(store, key, priority="P2"):
    """A newer analysis of `key` below P1, as the guard before PROJ-12 let it through."""
    row = {
        "run_id": store.start_run(datetime(2020, 1, 1), datetime(2020, 1, 2)),
        "cve_id": key[0],
        "host_id": key[1],
        "rule_priority": "P1",
        "final_priority": priority,
        "rationale": "Lowered.",
        "recommended_action": None,
        "evidence": {"route": "llm", "fingerprint": store.latest_fingerprints([key])[key]},
        "guard_result": "passed",
        "needs_review": False,
        "model": "fake-model",
        "prompt_version": "assess-v3",
        "langsmith_run_id": None,
        "embedding": None,
    }  # fmt: skip
    store.save_analyses([row])


@pytest.fixture(params=["bank", "plant"])
def lowered(request, tmp_path):
    """(store, inventory, key): one KEV pair stored at P2."""
    store = MemoryStore()
    if request.param == "bank":
        inv, key, records = inventory(tmp_path), SSH, fx.ALL
    else:
        inv, key, records = Inventory.load(PLANT), SWITCH, [SWITCH_FLAW]
    day(store, inv, records)
    assert store.current_findings()[key]["analysis"]["final_priority"] == "P1"
    store_below_p1(store, key)
    return store, inv, key


def lower(c):
    """The model tries again, citing a listed control."""
    control = c.host["compensating_controls"][0]
    return {"priority": "P2", "compensating_control": control}


@pytest.mark.parametrize("model", ["lowers", "agrees", "off"])
def test_stored_kev_pair_below_p1_is_repaired_once(lowered, model):
    store, inv, key = lowered
    llm = {"lowers": FakeAssessor(lower), "agrees": FakeAssessor(), "off": None}[model]
    before = copy.deepcopy(store.analyses)
    s, _ = day(store, inv, assessor=llm)
    assert s["stored_analyses"] == 1 and store.analyses[:-1] == before  # append-only
    new = store.analyses[-1]
    assert (new["cve_id"], new["host_id"], new["final_priority"]) == (*key, "P1")
    if model == "lowers":
        assert (new["guard_result"], new["needs_review"]) == (CORRECTED, False)
        assert new["evidence"]["guard_reasons"] == KEV_REASONS
        assert new["evidence"]["model_priority"] == "P2"
    assert s["reconcile"]["kev_restored"] == 1 and events(store) == []
    assert " · host facts changed 0 · KEV back to P1: 1 |" in s["digest"]
    assert [(p["cve_id"], p["host_id"]) for p in s["p1"]] == [key]
    s, _ = day(store, inv, assessor=llm)
    assert s["stored_analyses"] == 0
    assert s["reconcile"] == reconcile.empty_counts(s["reconcile"]["checked"])
    assert s["reconcile"]["kev_restored"] == 0
    assert "KEV back" not in s["digest"] and "Current state" not in s["digest"]


def test_repair_works_over_the_cap_and_for_the_nvd_window(tmp_path):
    store, inv = MemoryStore(), inventory(tmp_path)
    day(store, inv, fx.ALL)
    store_below_p1(store, SSH)
    s, llm = day(store, inv, fx.ALL, cap=0)  # the CVE is in the NVD window, too
    assert llm.calls in ([], [[]]) and s["reconcile"]["kev_restored"] == 1
    assert s["stored_analyses"] == 1
    assert store.current_findings()[SSH]["analysis"]["final_priority"] == "P1"
    s, _ = day(store, inv)
    assert s["stored_analyses"] == 0 and s["reconcile"]["kev_restored"] == 0


def test_pair_with_changed_host_facts_is_counted_once(tmp_path):
    store = MemoryStore()
    day(store, inventory(tmp_path), fx.ALL)
    store_below_p1(store, SSH)
    s, llm = day(store, inventory(tmp_path, set_fact(SSH[1], zone="dmz")))
    assert llm.calls == [[SSH]] and s["stored_analyses"] == 1
    assert (s["reconcile"]["host_changed"], s["reconcile"]["kev_restored"]) == (1, 0)
    assert "KEV back" not in s["digest"]


def test_retired_pair_is_left_alone(tmp_path):
    store, gone = MemoryStore(), inventory(tmp_path, drop_host(SSH[1]))
    day(store, inventory(tmp_path, name="full.yaml"), fx.ALL)
    store_below_p1(store, SSH)
    s, _ = day(store, gone)
    assert s["reconcile"]["kev_restored"] == 0
    assert events(store) == [(*SSH, "retired", "host_removed")]
    pairs = {(p["cve_id"], p["host_id"]): p for p in store.findings_for_reconcile()}
    assert pairs[SSH]["kev_below_p1"] is False
    s, _ = day(store, gone)
    assert s["stored_analyses"] == 0 and s["reconcile"]["kev_restored"] == 0


def test_non_kev_pair_below_its_rule_priority_is_left_alone(tmp_path):
    store, inv = MemoryStore(), inventory(tmp_path)
    day(store, inv, fx.ALL)
    store_below_p1(store, TOMCAT)
    s, llm = day(store, inv, fx.ALL)
    assert llm.calls == [] and s["reconcile"]["kev_restored"] == 0


def test_cve_that_left_kev_is_assessed_once_from_the_current_record(tmp_path):
    store, inv = MemoryStore(), inventory(tmp_path)
    day(store, inv, fx.ALL)
    store_below_p1(store, SSH)
    raw = {k: v for k, v in fx.OPENSSH_IN_RANGE.items() if not k.startswith("cisa")}
    store.cves[SSH[0]] = (normalize(raw), raw)
    s, llm = day(store, inv, assessor=FakeAssessor(lower))
    assert llm.calls == [[SSH]] and s["reconcile"]["kev_restored"] == 1
    assert store.analyses[-1]["final_priority"] == "P2"
    s, llm = day(store, inv, assessor=FakeAssessor(lower))
    assert llm.calls == [] and s["reconcile"]["kev_restored"] == 0


def test_dry_run_lists_the_pair_and_writes_nothing(lowered, capsys):
    store, inv, key = lowered
    before = snapshot(store)
    assert reconcile.main(["--dry-run"], store=store, inventory=inv) == 0
    report = json.loads(capsys.readouterr().out)
    assert snapshot(store) == before
    assert report["kev_restored"] == 1 and report["host_changed"] == 0
    assert report["pairs"] == [
        {
            "action": "reassess",
            "cve_id": key[0],
            "host_id": key[1],
            "reason": "kev_below_p1",
        }
    ]


# ---------------------------------------------------------------- Postgres agrees


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_postgres_and_memory_agree(pgstore, tmp_path):  # noqa: F811
    as_agent(pgstore.conn)
    inv = inventory(tmp_path)
    all_keys = [TOMCAT, SSH, ("CVE-2026-1005", "fw-edge-01")]

    def run(store, inv, records, start, end):
        return triage.run(
            store,
            inv,
            pages(records),
            assessor=None,
            embedder=embed,
            start_override=f"2020-01-{start:02}T00:00:00",
            end_override=f"2020-01-{end:02}T00:00:00",
        )

    def view(store):
        return (
            {
                (p["cve_id"], p["host_id"]): (p["status"], p["kev_below_p1"])
                for p in store.findings_for_reconcile()
                if (p["cve_id"], p["host_id"]) in all_keys
            },
            store.latest_fingerprints(all_keys),
        )

    def both(step):
        stores = (pgstore, memory)
        results = [step(s) for s in stores]
        a, b = (view(s) for s in stores)
        assert a == b
        return a, results

    memory = MemoryStore()
    settled = FakeAssessor()
    both(
        lambda s: triage.run(
            s,
            inv,
            pages(fx.ALL),
            assessor=settled,
            embedder=embed,
            start_override="2020-01-01T00:00:00",
            end_override="2020-01-02T00:00:00",
        )
    )

    def lower_two(s):
        store_below_p1(s, SSH)
        store_below_p1(s, TOMCAT)  # not in KEV: stays settled

    (pairs, fps), _ = both(lower_two)
    assert pairs[SSH] == ("open", True) and pairs[TOMCAT] == ("open", False)
    assert fps[SSH]["deferred"] is True and "deferred" not in fps[TOMCAT]

    # repaired on a quiet day without a model, then nothing left to do
    (pairs, _), summaries = both(lambda s: run(s, inv, [], 2, 3))
    assert pairs[SSH] == ("open", False)
    assert [s["reconcile"]["kev_restored"] for s in summaries] == [1, 1]
    _, summaries = both(lambda s: run(s, inv, [], 3, 4))
    assert [s["reconcile"]["kev_restored"] for s in summaries] == [0, 0]
    assert [s["stored_analyses"] for s in summaries] == [0, 0]

    # below P1 again, then its host leaves the estate: retired, never "below P1"
    both(lambda s: store_below_p1(s, SSH))
    gone = inventory(tmp_path, drop_host(SSH[1]), name="gone.yaml")
    (pairs, fps), _ = both(lambda s: run(s, gone, [], 4, 5))
    assert pairs[SSH] == ("retired", False) and SSH not in fps
