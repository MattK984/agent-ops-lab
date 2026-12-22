"""PROJ-11: the plant (OT) estate next to an unchanged bank: inventory, matcher, profile, guard,
patch bundles, estate check and names in output. Offline."""

import hashlib
import json
import re

import fixtures as fx
import pytest
import yaml
from test_checkpoint_b import NOW, FakeAssessor, embed, go
from test_weekly import END, data, row

from cve_triage import notify, reconcile, triage, weekly
from cve_triage.assess import (
    BANK,
    HOST_FIELDS,
    OT,
    OT_FIELDS,
    Assessment,
    OTAssessment,
    build_prompt,
    host_facts,
    host_hash,
    profile_for,
    select_candidates,
)
from cve_triage.db import MemoryStore
from cve_triage.digest import estate_label, render
from cve_triage.evals.cases import load_frozen, rebuild_candidate
from cve_triage.matcher import Inventory, match_cve, parse_cpe
from cve_triage.normalize import normalize
from cve_triage.priority import WINDOW_REASON, guard

PLANT = fx.INVENTORY.with_name("plant-estate.yaml")
WIN = "cpe:2.3:o:microsoft:windows_server_2022"
BUNDLE = "Windows monthly cumulative update"
SCADA_WINDOW = "monthly, third Saturday, only updates released by the SCADA vendor"


@pytest.fixture(scope="module")
def bank():
    return Inventory.load(fx.INVENTORY)


@pytest.fixture(scope="module")
def plant():
    return Inventory.load(PLANT)


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def results(record, inventory):
    return {(r.host_id, r.result) for r in match_cve(normalize(record), inventory)}


def windows(cve_id, score=7.8, **kw):
    """Affects both Windows servers of the plant."""
    crit = fx.m(f"{WIN}:*:*:*:*:*:*:x64:*", ee="10.0.20348.6000")
    if score is None:
        kw["metrics"] = {}
    return fx.cve(cve_id, fx.conf(fx.node(crit)), score=score, **kw)


def firmware(product, version, hardware, cve_id="CVE-2026-3001", vendor="siemens"):
    """NVD's "firmware AND hardware model" shape."""
    return fx.cve(
        cve_id,
        fx.conf(
            fx.node(fx.m(f"cpe:2.3:o:{vendor}:{product}:{version}:*:*:*:*:*:*:*")),
            fx.node(
                *(
                    fx.m(f"cpe:2.3:h:{vendor}:{h}:-:*:*:*:*:*:*:*", vulnerable=False)
                    for h in hardware
                )
            ),
            operator="AND",
        ),
    )


# ------------------------------------------------------------ the bank is unchanged (values of main)

BANK_HASHES = {
    "fw-edge-01": "b9e706f7feab3504",
    "lb-dmz-01": "b629f19cf6c97f3a",
    "web-ob-01": "f12428611bfd1adf",
    "pay-gw-01": "d1b1f0e0506e4cd3",
    "db-core-01": "d92f566184a25a8d",
    "dc-ad-01": "9c9db3b3700e0ada",
    "virt-vc-01": "9ed8ffe5352fb3e7",
    "wiki-int-01": "900df18eda2714fb",
}


def test_bank_host_hashes_prompt_and_schema(bank):
    assert {h.id: host_hash(host_facts(h.meta)) for h in bank.hosts} == BANK_HASHES
    assert profile_for(bank.sector) is BANK and BANK.prompt_version == "assess-v3"
    assert sha(BANK.system_prompt) == (
        "ccc270b10fa2d0067c896a4bc2eb3593b784425f2ffce09931f60221550f7575"
    )
    assert BANK.schema is Assessment
    assert sha(json.dumps(Assessment.model_json_schema(), sort_keys=True)) == (
        "a5f0d4e5dcdc7936b565f390435cbe007d53c6f76ea69171c69f90271f24bf8a"
    )
    c01 = rebuild_candidate(load_frozen()[0]["inputs"])
    assert sha(json.dumps(build_prompt(c01))) == (
        "2ee57b1ed0810cc646b6a8ffbd33075a4143d1aa718c5de9d8497e2ac274e994"
    )


def test_bank_run_matches_routes_and_digests(bank):
    low = fx.cve(
        "CVE-2026-2001",
        fx.conf(fx.node(fx.m("cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*", ee="9.0.83"))),
        score=5.3,
    )
    store = MemoryStore()
    s = go(store, bank, [*fx.ALL, low], FakeAssessor(), cap=3)
    assert [(a["cve_id"], a["evidence"]["route"]) for a in store.analyses] == [
        ("CVE-2026-1001", "llm"),
        ("CVE-2026-1002", "llm"),
        ("CVE-2026-1005", "llm"),
        ("CVE-2026-1008", "cap"),
        ("CVE-2026-1013", "cap"),
        ("CVE-2026-2001", "rule-only"),
    ]
    matches = [
        (m.cve_id, m.host_id, m.cpe, m.result, m.detail) for _, m in store.matches
    ]
    assert sha(json.dumps(matches, sort_keys=True)) == (
        "ae1cf1ea99ec8d8d6ed1ec6636048f863621497d8d64606878084cacec2b3c08"
    )
    md = s["digest"].replace(s["langsmith_run_id"], "TRACE")
    assert "UTC · Musterbank AG (synthetic estate)\n" in md
    assert sha(md) == "f229a0dea710a7a2ba19e50c40e049631672e9891031b197cfc6ca377cb6a58e"
    b = triage.run(
        store,
        bank,
        source=triage.SOURCE_DEFERRED,
        deferred_cap=1,
        now=NOW,
        assessor=FakeAssessor(),
        embedder=embed,
    )
    assert sha(b["digest"].replace(b["langsmith_run_id"], "TRACE")) == (
        "dc686108e320c9da46d9a6d858e18d3fa060da3a6c975187a83b90a8dd1e95aa"
    )
    assert not {"estate", "baseline"} & set(s)


def test_bank_weekly_digest_and_caption(bank):
    assert sha(weekly.render(data(), bank)) == (
        "c1a82c1cd133535882874b0de21d02e79a3f08d82b63f66982b7a471b2af9a75"
    )
    assert sha(weekly.caption(data(), bank)) == (
        "79d98cc15fd37eada24cc87c3907c05fb187f376dd4e6335d124436f8025aa87"
    )


# ------------------------------------------------------------------------------------- inventory


def test_plant_inventory(bank, plant):
    assert (plant.organisation, plant.sector) == ("Musterwerk GmbH (synthetic)", "ot")
    assert len(plant.hosts) == 15
    assert not {h.id for h in plant.hosts} & {h.id for h in bank.hosts}
    for h in plant.hosts:
        assert set(OT_FIELDS) <= set(h.meta), h.id
    assert {
        h.id: s.patch_bundle for h in plant.hosts for s in h.software if s.patch_bundle
    } == {
        "scada-01": BUNDLE,
        "bkp-01": BUNDLE,
    }


@pytest.mark.parametrize("line", ["sector: OT", "sector: bank", "sector:"])
def test_unknown_or_empty_sector_stops_the_load(tmp_path, line):
    p = tmp_path / "inv.yaml"
    p.write_text(f"version: 1\n{line}\nhosts: []\n")
    with pytest.raises(ValueError, match="unknown sector"):
        Inventory.load(p)


def test_raw_prefix_keeps_escapes():
    cpe = parse_cpe(r"cpe:2.3:a:veeam:veeam_backup_\&_replication:12.1:*:*:*:*:*:*:*")
    assert cpe.raw_prefix(3) == r"cpe:2.3:a:veeam:veeam_backup_\&_replication"
    assert cpe.raw_prefix(4) == r"cpe:2.3:a:veeam:veeam_backup_\&_replication:12.1"


# --------------------------------------------------------------------------------------- matcher

SCALANCE = "scalance_xc208"


@pytest.mark.parametrize(
    ("models", "result"),
    [
        ([SCALANCE], "affected"),
        (["scalance_xb205-3", SCALANCE], "affected"),
        (["scalance_xb205-3"], "not_affected"),
        (["scalance_xc208g_poe"], "needs_review"),  # ours is a prefix of it
        (["scalance_xc"], "needs_review"),  # it is a prefix of ours
        (["scalance_xb205-3", "scalance_xc208g_poe"], "needs_review"),
    ],
)
def test_hardware_model_decides_a_running_on_condition(plant, models, result):
    record = firmware("scalance_xc208_firmware", "4.3", models)
    assert results(record, plant) == {("sw-cell-01", result)}


def test_no_hardware_of_that_vendor_stays_unknown(plant, bank):
    other_vendor = fx.cve(
        "CVE-2026-3002",
        fx.conf(
            fx.node(fx.m("cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*")),
            fx.node(
                fx.m(
                    "cpe:2.3:h:fortinet:fortigate_60f:-:*:*:*:*:*:*:*", vulnerable=False
                )
            ),
            operator="AND",
        ),
    )
    assert results(other_vendor, plant) == {("fw-ot-01", "needs_review")}
    on_bank = json.loads(json.dumps(other_vendor).replace("7.4.3", "7.2.4"))
    assert results(on_bank, bank) == {("fw-edge-01", "needs_review")}


def test_firmware_without_a_version_stays_needs_review(plant):
    record = firmware("scalance_xc208_firmware", "-", [SCALANCE])
    assert results(record, plant) == {("sw-cell-01", "needs_review")}


def test_hardware_entries_never_match_on_their_own(plant):
    pending = fx.cve(
        "CVE-2026-3003",
        status="Awaiting Analysis",
        metrics={},
        source="psirt@cisco.com",
        desc="A flaw in catalyst 9300 switches.",  # the default keyword of the hardware entry
    )
    vulnerable_hw = fx.cve(
        "CVE-2026-3004",
        fx.conf(fx.node(fx.m("cpe:2.3:h:cisco:catalyst_9300:-:*:*:*:*:*:*:*"))),
    )
    for record in (pending, vulnerable_hw):
        assert results(record, plant) == set()
        assert not plant.is_candidate(record)


@pytest.mark.parametrize(
    ("criteria", "host"),
    [
        (
            r"cpe:2.3:a:veeam:veeam_backup_\&_replication:12.1.2.172:*:*:*:*:*:*:*",
            "bkp-01",
        ),
        (
            r"cpe:2.3:o:siemens:simatic_s7-1500_cpu_1518-4_pn\/dp_mfp_firmware:3.1.0:*:*:*:*:*:*:*",
            "plc-press-01",
        ),
    ],
)
def test_escaped_names_pass_the_pre_filter(plant, criteria, host):
    record = fx.cve("CVE-2026-3005", fx.conf(fx.node(fx.m(criteria))))
    assert plant.is_candidate(record)
    assert results(record, plant) == {(host, "affected")}


# --------------------------------------------------------------------------------------- profile


def test_ot_facts_only_where_the_inventory_has_them(plant):
    (press,) = [h for h in plant.hosts if h.id == "plc-press-01"]
    facts = host_facts(press.meta)
    assert set(facts) == {*HOST_FIELDS, *OT_FIELDS}
    assert (facts["purdue_level"], facts["vendor_approval"]) == (1, True)
    assert set(host_facts({"zone": "dmz", "conduit": "x"})) == {*HOST_FIELDS, "conduit"}


def test_ot_profile_prompt_version_and_schema():
    assert profile_for("ot") is OT and OT.prompt_version == "assess-ot-v1"
    assert OT.system_prompt.startswith(
        "You are a vulnerability-management analyst for the plants of a manufacturer"
    )
    assert OT.system_prompt.endswith("P3 = regular cycle. P4 = backlog.")
    base, ot = Assessment.model_json_schema(), OTAssessment.model_json_schema()
    was = base["properties"]["cited_fields"].pop("description")
    now = ot["properties"]["cited_fields"].pop("description")
    assert ot == base  # the description is the only difference
    assert now == was + (
        ", purdue_level, security_zone, conduit, safety_impact, vendor_approval"
    )
    with pytest.raises(ValueError, match="no profile"):
        profile_for("bank")


def test_llm_assessor_uses_its_profile(monkeypatch):
    from cve_triage.assess import LLMAssessor

    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    sent = {}

    class Chain:
        def batch(self, prompts, config, return_exceptions):
            sent.update(prompts=prompts, metadata=config["metadata"])
            return [{"raw": None, "parsed": None, "parsing_error": None}]

    c = rebuild_candidate(load_frozen()[0]["inputs"])
    for args, profile in (({}, BANK), ({"profile": OT}, OT)):
        a = LLMAssessor(**args)
        a.chain = Chain()  # type: ignore[assignment]
        a([c])
        assert sent["prompts"][0][0] == ("system", profile.system_prompt)
        assert sent["metadata"] == {"prompt_version": profile.prompt_version}


# ------------------------------------------------------------------------- maintenance window check


def check(action, ot=True, patch_window="twice a year in the plant shutdown", **kw):
    fields = {
        "cve_id": "CVE-2026-1",
        "host_id": "h",
        "priority": "P2",
        "rationale": "Because.",
        "recommended_action": action,
        "cited_fields": [],
        **kw,
    }
    return guard(
        cve_id="CVE-2026-1",
        host_id="h",
        rule="P2",
        controls=[],
        output=Assessment(**fields),
        ot=ot,
        patch_window=patch_window,
    )


@pytest.mark.parametrize(
    "action",
    [
        "Update the PLC firmware immediately.",
        "Block port 502. Then PATCH the PLC right  away.",
        "Reboot the switch within 24 hours",
        "Plan an emergency upgrade.",
        "Wait for the vendor.\nInstall the fix today",
    ],
)
def test_window_check_flags_and_keeps_priority(action):
    g = check(action)
    assert (g.final_priority, g.result, g.needs_review) == ("P2", "passed", True)
    assert g.reasons == ["agrees with rule floor", WINDOW_REASON]


@pytest.mark.parametrize(
    "action",
    [
        "Block port 502 now. Update the firmware in the next maintenance window.",
        "Patch now after vendor approval.",
        "Isolate the asset immediately.",
        "Patch in the next shutdown, not now.",
        "Block access to the unpatched PLC now.",
    ],
)
def test_window_check_lets_good_advice_pass(action):
    g = check(action)
    assert (g.needs_review, g.reasons) == (False, ["agrees with rule floor"])


def test_window_check_exceptions():
    urgent = "Update the firmware immediately."
    emergency = "monthly, third Saturday; Emergency change possible within 24 h"
    assert check(urgent, patch_window=emergency).needs_review is False
    assert check(urgent, ot=False).needs_review is False
    assert check(urgent, patch_window=None).needs_review is True
    rejected = check(urgent, rationale=" ")
    assert rejected.result == "rejected" and WINDOW_REASON not in rejected.reasons


def test_plant_run_flags_the_action_and_stores_the_ot_version(plant):
    flaw = firmware("scalance_xc208_firmware", "4.3", [SCALANCE])
    llm = FakeAssessor(lambda c: {"recommended_action": "Update the firmware now."})
    store = MemoryStore()
    s = go(store, plant, [flaw], llm)
    (a,) = store.analyses
    assert a["needs_review"] and WINDOW_REASON in a["evidence"]["guard_reasons"]
    assert a["recommended_action"] == "Update the firmware now."
    assert a["prompt_version"] == s["prompt_version"] == "assess-ot-v1"
    assert "· prompt assess-ot-v1 ·" in s["digest"]
    assert "UTC · Musterwerk GmbH (synthetic estate)\n" in s["digest"]


# --------------------------------------------------------------------------------- patch bundles


def route_of(record, inventory):
    n = normalize(record)
    cands, stats = select_candidates(
        match_cve(n, inventory), {n.cve_id: n}, inventory, {}
    )
    return {c.host_id: c.route for c in cands}, stats


def test_only_known_scores_below_9_without_kev_are_bundled(plant):
    routes, stats = route_of(windows("CVE-2026-4001", 8.9), plant)
    assert routes == {"scada-01": "bundle", "bkp-01": "bundle"}
    assert (stats["bundle"], stats["llm"]) == (2, 0)
    for record in (
        windows("CVE-2026-4002", 9.0),
        windows("CVE-2026-4003", None),
        windows("CVE-2026-4004", 5.0, kev="2026-12-01"),
    ):
        routes, stats = route_of(record, plant)
        assert set(routes.values()) == {"llm"} and "bundle" not in stats


def test_a_pair_with_an_unbundled_product_is_not_bundled(plant):
    mixed = fx.cve(
        "CVE-2026-4005",
        fx.conf(
            fx.node(
                fx.m(f"{WIN}:*:*:*:*:*:*:x64:*", ee="10.0.20348.6000"),
                fx.m("cpe:2.3:a:siemens:simatic_wincc:7.5:sp2:*:*:*:*:*:*"),
            )
        ),
        score=7.8,
    )
    assert route_of(mixed, plant)[0] == {"scada-01": "llm", "bkp-01": "bundle"}


@pytest.fixture
def bundled(plant):
    """One model pair and three bundled CVEs on two servers (P2 on the critical one)."""
    records = [
        windows("CVE-2026-4001", 8.9),
        windows("CVE-2026-4006", 7.5),
        windows("CVE-2026-4007", 3.1),
        windows("CVE-2026-4002", 9.8),
    ]
    store, llm = MemoryStore(), FakeAssessor()
    return store, llm, go(store, plant, records, llm)


def test_bundled_rows_are_stored_like_rule_only_rows(bundled):
    store, llm, s = bundled
    assert llm.calls == [
        [("CVE-2026-4002", "scada-01"), ("CVE-2026-4002", "bkp-01")]
    ] or (
        sorted(llm.calls[0])
        == [("CVE-2026-4002", "bkp-01"), ("CVE-2026-4002", "scada-01")]
    )
    (a,) = [
        a
        for a in store.analyses
        if (a["cve_id"], a["host_id"]) == ("CVE-2026-4001", "scada-01")
    ]
    assert (a["final_priority"], a["rule_priority"], a["model"]) == (
        "P2",
        "P2",
        "rule-only",
    )
    assert (a["needs_review"], a["recommended_action"]) == (False, None)
    assert (a["evidence"]["route"], a["evidence"]["patch_bundle"]) == ("bundle", BUNDLE)
    assert a["rationale"] == (
        "Rule priority: CVSS 8.9 >= 7.0 on a critical internal host "
        "(zone=internal, criticality=critical). "
        f"Not sent to the model: fixed by the {BUNDLE}."
    )
    assert s["assessment"]["bundle"] == 6 and s["assessment"]["llm"] == 2


def test_run_digest_lists_one_change_per_host(bundled):
    _, _, s = bundled
    md = s["digest"]
    section = md[md.index("## Patch bundles") : md.index("_Trace")]
    assert section == (
        "## Patch bundles\n\n"
        f"- bkp-01 · {BUNDLE}: 3 CVEs in one change (P3 2 · P4 1) · window: monthly, third Saturday\n"
        f"- scada-01 · {BUNDLE}: 3 CVEs in one change (P2 2 · P4 1) · window: {SCADA_WINDOW}\n\n"
    )
    assert md.index("## P2 · 1") < md.index("## Patch bundles")
    assert "| Priorities P1 / P2 / P3 / P4 | 1 / 3 / 2 / 2 |" in md  # all 8 pairs
    assert (
        "| Assessed by model / rule only / over cap / patch bundle | 2 / 0 / 0 / 6 |"
        in md
    )
    assert "CVE-2026-4001" not in md and "## P3 / P4" not in md


def test_a_later_kev_date_sends_the_pair_to_the_model(bundled, plant):
    store, llm, _ = bundled
    s = go(store, plant, [windows("CVE-2026-4001", 8.9)], llm)
    assert s["assessment"]["unchanged"] == 2
    s = go(store, plant, [windows("CVE-2026-4001", 8.9, kev="2026-12-20")], llm)
    assert s["assessment"]["llm"] == 2 and "bundle" not in s["assessment"]
    assert store.analyses[-1]["rule_priority"] == "P1"


def test_bundled_rows_are_never_recalled_rows_without_a_route_are():
    def analysis(cve, evidence, x):
        a = {
            "run_id": 1,
            "cve_id": cve,
            "host_id": "h",
            "final_priority": "P2",
            "rule_priority": "P2",
            "guard_result": "passed",
            "rationale": "r",
            "model": "rule-only",
            "embedding": [1.0, x],
        }
        return a | evidence

    store = MemoryStore()
    store.analyses = [
        *(analysis(f"B-{i}", {"evidence": {"route": "bundle"}}, 0.0) for i in range(5)),
        analysis("NO-ROUTE", {"evidence": {}}, 0.1),
        analysis("RULE", {"evidence": {"route": "rule-only"}}, 0.2),
        analysis("NO-EVIDENCE", {}, 0.3),
    ]
    got = [r["cve_id"] for r in store.recall([1.0, 0.0], 3, -1)]
    assert got == ["NO-ROUTE", "RULE", "NO-EVIDENCE"]


def test_bundled_rows_get_no_embedding(bundled):
    store, _, _ = bundled
    assert {a["evidence"]["route"]: a["embedding"] is None for a in store.analyses} == {
        "llm": False,
        "bundle": True,
    }


def open_bundle(cve, host, prio, cvss):
    return row(cve, host, prio, route="bundle", cvss=cvss) | {"patch_bundle": BUNDLE}


def test_weekly_bundle_section_and_counts(plant):
    d = data()
    d["open"] += [
        open_bundle("CVE-2026-4001", "scada-01", "P2", 8.9),
        open_bundle("CVE-2026-4006", "scada-01", "P3", 5.0),
        open_bundle("CVE-2026-4006", "bkp-01", "P3", 5.0),
    ]
    d["activity"].append(
        d["activity"][3] | {"route": "bundle", "n": 3}  # next to 75 rule-only rows
    )
    st = weekly.stats(d)
    assert (st["bundle"], st["rule_only"], st["analyses"]) == (3, 75, 244)
    assert st["open"] == {"P1": 2, "P2": 3, "P3": 3, "P4": 0}
    md = weekly.render(d, plant)
    assert (
        "### Patch bundles\n\n"
        f"- bkp-01 · {BUNDLE}: 1 CVE in one change (P3 1) · window: monthly, third Saturday\n"
        f"- scada-01 · {BUNDLE}: 2 CVEs in one change (P2 1 · P3 1) · window: {SCADA_WINDOW}\n"
        "\n### Per host\n"
    ) in md
    assert "### P2 · 2\n" in md and "CVE-2026-4001" not in md
    assert "Per host: dc-ad-01 2\n" in md
    assert (
        "| New or changed analyses | 244 · model 42 / rule only 75 / deferred 124"
        " / patch bundle 3 |"
    ) in md
    assert "bundle" not in weekly.stats(data())


# ----------------------------------------------------------------------- estate check and names


def test_another_estates_database_stops_before_nvd_and_model(bank, plant):
    store, llm = MemoryStore(), FakeAssessor()
    go(store, bank, fx.ALL, llm)
    calls = len(llm.calls)

    def no_nvd(start, end):
        raise AssertionError("NVD called")

    with pytest.raises(SystemExit) as stop:
        triage.run(store, plant, no_nvd, now=NOW, assessor=llm, embedder=embed)
    assert stop.value.code == (
        "this database belongs to another estate "
        "(hosts: dc-ad-01, fw-edge-01, pay-gw-01, virt-vc-01, web-ob-01); set CVE_DB"
    )
    assert len(store.runs) == 1 and len(llm.calls) == calls
    assert store.finding_events == []


def test_estate_check_passes_empty_and_shared(bank, plant):
    store = MemoryStore()
    assert reconcile.foreign_estate(store, plant) is None
    go(store, bank, fx.ALL, FakeAssessor())
    one = Inventory([h for h in bank.hosts if h.id == "dc-ad-01"] + plant.hosts)
    assert reconcile.foreign_estate(store, one) is None


def test_reconcile_dry_run_warns_on_stderr_and_goes_on(bank, plant, capsys):
    store = MemoryStore()
    go(store, bank, fx.ALL, FakeAssessor())
    capsys.readouterr()
    assert reconcile.main(["--dry-run"], store=store, inventory=plant) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)["retired"]["host_removed"] == 5
    assert err.startswith("warning: this database belongs to another estate (hosts: ")
    assert reconcile.main(["--dry-run"], store=store, inventory=bank) == 0
    assert capsys.readouterr().err == ""


def test_estate_label_and_digest_without_an_organisation():
    assert estate_label(None) == estate_label(Inventory([])) == "synthetic estate"
    summary = {"run_id": 1, "window_start": "a", "window_end": "b"}
    assert "Window a → b UTC · synthetic estate\n" in render(summary, [])


def test_telegram_names_the_plant_only(bank, plant):
    tomcat, switch = (
        fx.TOMCAT,
        firmware("ios_xe", "17.12.4", ["catalyst_9300"], vendor="cisco"),
    )
    s = go(MemoryStore(), plant, [switch], FakeAssessor())
    alert = notify.daily_alert(s)
    assert alert.startswith("🔴 <b>CVE triage · Musterwerk GmbH · 1 new P1</b>\n")
    s = go(MemoryStore(), bank, [tomcat], FakeAssessor())
    assert notify.daily_alert(s).startswith("🔴 <b>CVE triage · 1 new P1</b>\n")
    assert "<b>CVE triage · Musterwerk GmbH · weekly digest</b>" in weekly.caption(
        data(), plant
    )


def test_telegram_counts_bundles_only_when_there_are_some(bundled, bank):
    _, _, s = bundled
    assert "deferred 0 · patch bundle 6 · guard 8 / 0 / 0" in notify.daily_alert(s)
    s = go(MemoryStore(), bank, [fx.TOMCAT], FakeAssessor())
    assert "bundle" not in notify.daily_alert(s)


def test_trace_metadata_has_estate_and_sector(monkeypatch, bank, plant):
    seen = []
    real = triage.build_graph

    def spy(*args, **kw):
        graph = real(*args, **kw)

        class Wrapped:
            def invoke(self, state, config):
                seen.append(config["metadata"])
                return graph.invoke(state, config)

        return Wrapped()

    monkeypatch.setattr(triage, "build_graph", spy)
    for inventory in (plant, bank):
        go(MemoryStore(), inventory, [])
    assert [(m["estate"], m["sector"]) for m in seen] == [
        ("Musterwerk GmbH (synthetic)", "ot"),
        ("Musterbank AG (synthetic)", None),
    ]


# -------------------------------------------------------------------------------- compose settings


def test_compose_defaults_keep_the_bank_and_the_main_database():
    repo = fx.INVENTORY.parents[3]
    env = yaml.safe_load((repo / "compose.yaml").read_text())["services"]["cve-triage"][
        "environment"
    ]
    assert env["CVE_INVENTORY"] == "${CVE_INVENTORY:-/app/inventory/bank-estate.yaml}"
    assert env["PGDATABASE"] == "${CVE_DB:-${POSTGRES_DB:-agent_ops}}"
    assert env["TRIAGE_BASELINE"] == "${TRIAGE_BASELINE:-}"
    example = (repo / ".env.example").read_text()
    for line in (
        "CVE_INVENTORY=/app/inventory/plant-estate.yaml",
        "CVE_DB=",
        "TRIAGE_BASELINE=",
    ):
        assert re.search(rf"^{re.escape(line)}$", example, re.MULTILINE), line


def test_weekly_job_loads_the_inventory(monkeypatch, tmp_path):
    """An unknown sector stops the weekly job before it connects to the database."""
    p = tmp_path / "inv.yaml"
    p.write_text("sector: nope\nhosts: []\n")
    monkeypatch.setenv("CVE_INVENTORY", str(p))
    monkeypatch.setenv("DATABASE_URL", "host=/nonexistent")
    monkeypatch.setenv("TRIAGE_NOTIFY", "off")
    with pytest.raises(ValueError, match="unknown sector 'nope'"):
        weekly.main()


def test_open_bundle_fixture_is_current():
    assert open_bundle("C", "h", "P3", 5.0)["created_at"] < END
