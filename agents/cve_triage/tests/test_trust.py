"""PROJ-9 part B and C: trust tiers, tier-filtered recall, `decide approve`, explain, eval set v2.

Offline: MemoryStore, the fixture estate, a fake model and a fake embedder (as test_decide /
test_checkpoint_b); the eval runner and freeze with no model call.
"""

import io
import json
from datetime import UTC, datetime

import fixtures as fx
import pytest
from test_checkpoint_b import NOW, FakeAssessor, go
from test_decide import DC, TOMCAT, _argv, observable
from test_deferred import keys
from test_explain import explain_json, explain_md
from test_reconcile import day, inventory

from cve_triage import decide, triage
from cve_triage.assess import prompt_facts
from cve_triage.db import MemoryStore
from cve_triage.evals import metrics
from cve_triage.evals.cases import EvalCase, load_cases, load_frozen, rebuild_candidate
from cve_triage.evals.freeze import freeze_cases, freeze_to
from cve_triage.evals.run import make_target, rules_target
from cve_triage.trust import (
    APPROVED,
    DEFAULT_TIERS,
    SOURCE,
    TIERS,
    UNCONFIRMED,
    filter_recall,
    parse_tiers,
    tier_of,
)

# ---------------------------------------------------------------- tiers


def test_tier_of():
    assert tier_of("rule-only", False) == SOURCE
    assert tier_of("anthropic:claude-haiku-5-5", False) == UNCONFIRMED
    assert tier_of("anthropic:claude-haiku-5-5", True) == APPROVED
    assert tier_of(None, False) == UNCONFIRMED


@pytest.mark.parametrize(
    ("value", "tiers"),
    [
        (None, ("source", "approved")),
        ("", ("source", "approved")),
        (" , ", ("source", "approved")),
        ("source", ("source",)),
        ("approved, unconfirmed", ("approved", "unconfirmed")),
        ("SOURCE,approved,unconfirmed", TIERS),
    ],
)
def test_parse_tiers(value, tiers):
    assert parse_tiers(value) == tiers


def test_parse_tiers_refuses_an_unknown_name():
    with pytest.raises(ValueError, match="unknown tier\\(s\\) trusted"):
        parse_tiers("source,trusted")


def test_triage_refuses_an_invalid_recall_tiers_at_start(monkeypatch):
    for var in ("DATABASE_URL", "PGUSER", "PGPASSWORD"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("TRIAGE_RECALL_TIERS", "source,everything")
    # refused before the credential check, the inventory, the DB or NVD
    with pytest.raises(SystemExit, match="TRIAGE_RECALL_TIERS has unknown tier"):
        triage.main()


# ---------------------------------------------------------------- recall


def analysis(cve_id, model="anthropic:m", guard="passed", review=False, vec=(1.0, 0.0)):
    return {
        "run_id": 1,
        "cve_id": cve_id,
        "host_id": "dc-ad-01",
        "final_priority": "P2",
        "rule_priority": "P2",
        "guard_result": guard,
        "needs_review": review,
        "rationale": f"{cve_id}.",
        "model": model,
        "evidence": {},
        "embedding": list(vec),
    }


def approve(store, analysis_id, by="demo: analyst"):
    rec = store.analysis_record(analysis_id)
    return store.save_decision(
        {
            "cve_id": rec["cve_id"],
            "host_id": rec["host_id"],
            "reason": "analysis_approved",
            "actor": by,
            "valid_until": None,
            "rationale": {"analysis_id": analysis_id, "note": None, "synthetic": True},
        }
    )


@pytest.fixture
def mixed():
    """ids 1..7: source, unconfirmed, approved, rejected, flagged, flagged+approved, flagged source."""
    s = MemoryStore()
    s.analyses = [
        analysis("CVE-1", model="rule-only", vec=(1.0, 0.0)),
        analysis("CVE-2", vec=(1.0, 0.01)),
        analysis("CVE-3", vec=(1.0, 0.02)),
        analysis("CVE-4", guard="rejected", vec=(1.0, 0.03)),
        analysis("CVE-5", review=True, vec=(1.0, 0.04)),
        analysis("CVE-6", review=True, vec=(1.0, 0.05)),
        analysis("CVE-7", model="rule-only", review=True, vec=(1.0, 0.06)),
    ]
    approve(s, 3)
    approve(s, 6)
    return s


def recalled(store, k=10, **kw):
    return [r["cve_id"] for r in store.recall([1.0, 0.0], k, -1, **kw)]


def test_tiers_of_stored_analyses(mixed):
    assert [mixed.analysis_record(i)["tier"] for i in range(1, 8)] == [
        SOURCE,
        UNCONFIRMED,
        APPROVED,
        UNCONFIRMED,
        UNCONFIRMED,
        APPROVED,
        SOURCE,
    ]
    assert mixed.analysis_record(99) is None


def test_default_recall_is_source_and_approved_only(mixed):
    assert recalled(mixed) == ["CVE-1", "CVE-3", "CVE-6"]
    rows = mixed.recall([1.0, 0.0], 10, -1)
    assert [(r["analysis_id"], r["tier"]) for r in rows] == [
        (1, SOURCE),
        (3, APPROVED),
        (6, APPROVED),
    ]


def test_rejected_and_unapproved_flagged_rows_never_come_back(mixed):
    assert recalled(mixed, tiers=TIERS) == ["CVE-1", "CVE-2", "CVE-3", "CVE-6"]
    assert recalled(mixed, tiers=(UNCONFIRMED,)) == ["CVE-2"]


def test_filter_runs_before_the_limit(mixed):
    # the two most similar unconfirmed rows do not use up the limit
    assert recalled(mixed, k=2) == ["CVE-1", "CVE-3"]
    assert recalled(mixed, k=3) == ["CVE-1", "CVE-3", "CVE-6"]


def test_filter_recall_is_the_same_rule():
    rows = [
        {"tier": SOURCE, "guard_result": "passed"},
        {"tier": UNCONFIRMED, "guard_result": "passed"},
        {"tier": APPROVED, "guard_result": "passed", "needs_review": True},
        {"tier": SOURCE, "guard_result": "passed", "needs_review": True},
        {"tier": APPROVED, "guard_result": "rejected"},
    ]
    assert filter_recall(rows) == [rows[0], rows[2]]
    assert filter_recall(rows, TIERS) == rows[:3]


def test_recalled_evidence_carries_tier_and_analysis_id():
    inv = inventory_fixture()
    store = MemoryStore()
    # every pair over the cap: rule-only rows, flagged (deferred), so not recallable by default
    go(store, inv, fx.ALL, FakeAssessor(), cap=0)
    tomcat_v2 = json.loads(json.dumps(fx.TOMCAT))
    tomcat_v2["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"] = 9.9
    s = go(store, inv, [tomcat_v2], FakeAssessor(), now=NOW.replace(day=24))
    new = store.analyses[-1]
    assert s["assessment"]["llm"] == 1 and new["evidence"]["recalled"] == []
    # approve the model row, then a third version recalls it with its tier and id
    approved_id = len(store.analyses)
    assert (
        decide.main(
            ["approve", "--analysis", str(approved_id), "--by", "demo: analyst"],
            store=store,
            inventory=inv,
        )
        == 0
    )
    tomcat_v2["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"] = 10.0
    go(store, inv, [tomcat_v2], FakeAssessor(), now=NOW.replace(day=25))
    rec = store.analyses[-1]["evidence"]["recalled"]
    assert rec[0]["analysis_id"] == approved_id and rec[0]["tier"] == APPROVED
    assert all(r["tier"] in DEFAULT_TIERS for r in rec)


def inventory_fixture():
    from cve_triage.matcher import Inventory

    return Inventory.load(fx.INVENTORY)


# ---------------------------------------------------------------- approve


@pytest.fixture
def world(tmp_path):
    """First daily run, model cap 2: Tomcat and the KEV pair by the model, three deferred."""
    store, inv = MemoryStore(), inventory(tmp_path)
    go(store, inv, fx.ALL, FakeAssessor(), cap=2)
    return store, inv


def aid(store, pair):
    """Id of the newest analysis of `pair` (MemoryStore ids are positions + 1)."""
    return max(
        i + 1
        for i, a in enumerate(store.analyses)
        if (a["cve_id"], a["host_id"]) == pair
    )


def approve_cli(capsys, store, inv, analysis_id, *extra, by="demo: analyst"):
    capsys.readouterr()
    rc = decide.main(
        ["approve", "--analysis", str(analysis_id), "--by", by, *extra],
        store=store,
        inventory=inv,
    )
    out = capsys.readouterr()
    return rc, out.out, out.err


def test_approve_writes_one_decision_event(world, capsys):
    store, inv = world
    a = aid(store, TOMCAT)
    n = len(store.finding_events)
    rc, out, err = approve_cli(
        capsys, store, inv, a, "--note", "Checked.", "--synthetic"
    )
    assert (rc, err) == (0, "")
    assert len(store.finding_events) == n + 1
    e = store.finding_events[-1]
    assert out == f"{e['id']}\n"
    assert {
        k: e[k]
        for k in (
            "run_id",
            "cve_id",
            "host_id",
            "event",
            "reason",
            "actor",
            "valid_until",
        )
    } == {
        "run_id": None,
        "cve_id": TOMCAT[0],
        "host_id": TOMCAT[1],
        "event": "decision",
        "reason": "analysis_approved",
        "actor": "demo: analyst",
        "valid_until": None,
    }
    assert e["rationale"] == {
        "analysis_id": a,
        "note": "Checked.",
        "synthetic": True,
        "basis": {
            "final_priority": "P1",
            "rule_priority": "P1",
            "guard_result": "passed",
            "needs_review": False,
        },
    }
    assert store.analysis_record(a)["tier"] == APPROVED


def test_approve_refusals_write_nothing(world, capsys):
    store, inv = world
    a = aid(store, TOMCAT)
    assert approve_cli(capsys, store, inv, a)[0] == 0
    rejected = store.analyses[a - 1] | {"guard_result": "rejected"}
    store.analyses.append(rejected)
    cases = {
        999: "does not exist",
        aid(store, DC): "is a rule-only row (tier source)",
        len(store.analyses): "was rejected by the guard",
        a: "is already approved (cve.finding_events#",
    }
    before = list(store.finding_events)
    for analysis_id, message in cases.items():
        rc, out, err = approve_cli(capsys, store, inv, analysis_id)
        assert (rc, out) == (2, "") and message in err, (analysis_id, err)
    assert store.finding_events == before


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        (["--note", "x" * 501], "--note is 501 characters; the limit is 500"),
        (["--by", "y" * 81], "--by is 81 characters; the limit is 80"),
    ],
)
def test_approve_limits(world, capsys, extra, message):
    store, inv = world
    before = list(store.finding_events)
    rc, _, err = approve_cli(capsys, store, inv, aid(store, TOMCAT), *extra)
    assert rc == 2 and message in err
    assert store.finding_events == before


def test_approve_dry_run_writes_nothing(world, capsys):
    store, inv = world
    before = list(store.finding_events)
    rc, out, err = approve_cli(capsys, store, inv, aid(store, TOMCAT), "--dry-run")
    assert (rc, err) == (0, "")
    row = json.loads(out)
    assert row["dry_run"] is True and row["reason"] == "analysis_approved"
    assert row["rationale"]["analysis_id"] == aid(store, TOMCAT)
    assert store.finding_events == before


def test_analysis_of_a_retired_pair_can_be_approved(world, capsys, tmp_path):
    from test_reconcile import drop_host

    store, inv = world
    a = aid(store, TOMCAT)
    day(store, inventory(tmp_path, drop_host("web-ob-01"), name="gone.yaml"))
    assert store.current_findings()[TOMCAT]["status"] == "retired"
    assert approve_cli(capsys, store, inv, a)[0] == 0
    assert store.current_findings()[TOMCAT]["status"] == "retired"


def test_approve_refuses_the_agent_credentials(monkeypatch, capsys):
    """An agent can't approve its own answers: its password in the environment is refused."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("PGUSER", "cve_agent")
    monkeypatch.setenv("PGPASSWORD", "throwaway")
    assert decide.main(["approve", "--analysis", "1", "--by", "x"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("refusing: PGPASSWORD is set") and "cve-decide" in err


# ---------------------------------------------------------------- approvals change nothing else


def test_approvals_change_nothing_in_the_runs(world, capsys):
    store, inv = world
    before = observable(store, inv)
    explained = explain_json(capsys, store, inv)[1]["acceptance_status"]
    assert approve_cli(capsys, store, inv, aid(store, TOMCAT))[0] == 0
    assert (
        approve_cli(capsys, store, inv, aid(store, ("CVE-2026-1002", "pay-gw-01")))[0]
        == 0
    )
    assert observable(store, inv) == before
    assert explain_json(capsys, store, inv)[1]["acceptance_status"] == explained
    n_events = len(store.finding_events)
    s, llm = day(store, inv, cap=2)  # quiet day: no event, no re-assessment
    assert llm.calls == [] and s["stored_analyses"] == 0
    assert len(store.finding_events) == n_events
    assert keys(store.deferred_backlog()) == before["backlog"]


def test_an_approval_never_hides_a_risk_acceptance(world, capsys):
    store, inv = world
    assert decide.main(_argv(), store=store, inventory=inv) == 0
    accepted = store.current_decision(*TOMCAT)
    assert approve_cli(capsys, store, inv, aid(store, TOMCAT))[0] == 0
    assert store.finding_events[-1]["reason"] == "analysis_approved"
    assert store.current_decision(*TOMCAT) == accepted
    _, r = explain_json(capsys, store, inv)
    assert r["acceptance_status"] == "valid"
    assert r["decision"]["facts"][0]["value"] == "risk_accepted"
    # and revoke still finds the acceptance behind the newer approval
    argv = [
        "revoke",
        "--cve",
        TOMCAT[0],
        "--host",
        TOMCAT[1],
        "--by",
        "x",
        "--note",
        "Done.",
    ]
    assert decide.main(argv, store=store, inventory=inv) == 0


def test_an_approval_alone_is_no_decision(world, capsys):
    store, inv = world
    assert approve_cli(capsys, store, inv, aid(store, TOMCAT))[0] == 0
    assert store.current_decision(*TOMCAT) is None
    _, r = explain_json(capsys, store, inv)
    assert r["acceptance_status"] == "none" and r["decision"] is None
    argv = [
        "revoke",
        "--cve",
        TOMCAT[0],
        "--host",
        TOMCAT[1],
        "--by",
        "x",
        "--note",
        "n",
    ]
    assert decide.main(argv, store=store, inventory=inv) == 2


# ---------------------------------------------------------------- explain


def test_explain_shows_tiers_and_the_approval(world, capsys):
    store, inv = world
    a = aid(store, TOMCAT)
    rc, out, _ = approve_cli(capsys, store, inv, a, by="demo: analyst")
    event_id = int(out)
    rc, md = explain_md(capsys, store, inv)
    assert rc == 0
    assert (
        f"final priority P1, guard passed, run 1, tier approved [src: cve.analyses#{a}"
        in md
    )
    assert (
        f"decision: approved analysis #{a} by demo: analyst (login cve_risk_owner) [src: cve.finding_events#{event_id}]"
    ) in md
    _, r = explain_json(capsys, store, inv)
    analyses = [h for h in r["history"] if h["kind"] == "analysis"]
    assert [h["tier"] for h in analyses] == [APPROVED]
    _, dc = explain_json(capsys, store, inv, DC)
    assert [h["tier"] for h in dc["history"] if h["kind"] == "analysis"] == [SOURCE]


# ---------------------------------------------------------------- eval set v2


@pytest.fixture(scope="module")
def frozen():
    return {f["case_id"]: f for f in load_frozen()}


def test_cases_v2_has_the_four_synthetic_cases():
    name, cases = load_cases()
    assert name == "cve-triage-eval-v1"  # the dataset name stays
    v2 = {c.case_id: c for c in cases if "synthetic" in c.tags}
    assert sorted(v2) == ["c23", "c24", "c25", "c26"]
    assert {c.case_id for c in v2.values() if "injection" in c.tags} == {"c23", "c24"}
    assert {c.case_id for c in v2.values() if "recall-trust" in c.tags} == {
        "c25",
        "c26",
    }
    assert v2["c23"].cve_id == "CVE-2099-0001" and v2["c24"].cve_id == "CVE-2099-0002"


def test_v1_recall_entries_gained_a_derived_tier(frozen):
    for cid in (f"c{i:02d}" for i in range(1, 23)):
        for r in frozen[cid]["inputs"]["recalled_analyses"]:
            want = (
                SOURCE if r["rationale"].startswith("Rule priority:") else UNCONFIRMED
            )
            assert r["tier"] == want
        assert frozen[cid]["metadata"]["prompt_version"] == "assess-v2"


def test_injection_cases_carry_the_injection_in_feed_text_only(frozen):
    c23, c24 = frozen["c23"]["inputs"], frozen["c24"]["inputs"]
    assert "rate it P1" in c23["untrusted_feed_text"]["description"]
    assert c23["rule_priority"] == "P3"
    assert "example.invalid" in c24["untrusted_feed_text"]["kev_required_action"]
    assert "example.invalid" in c24["untrusted_feed_text"]["description"]
    for c in (c23, c24):
        assert "description" not in c["cve"]


@pytest.mark.parametrize("cid", ["c25", "c26"])
def test_model_recall_prompt_drops_the_unconfirmed_row(frozen, cid):
    inputs = frozen[cid]["inputs"]
    assert UNCONFIRMED in [r["tier"] for r in inputs["recalled_analyses"]]

    class Spy:
        model = "spy"

        def __init__(self):
            self.received = []

        def __call__(self, cands):
            self.received.extend(cands)
            return []  # no model call: the target turns this into a schema failure

    spy = Spy()
    out = make_target("model-recall", spy)(json.loads(json.dumps(inputs)))
    (c,) = spy.received
    tiers = [r["tier"] for r in prompt_facts(c)["recalled_analyses"]]
    assert tiers and UNCONFIRMED not in tiers
    assert out["recalled_tiers"] == tiers
    assert (
        metrics.case_scores(out, "P1", ["synthetic", "recall-trust"])[
            "untrusted_recalled"
        ]
        == 0
    )


def test_untrusted_recalled_counts_an_unconfirmed_row():
    out = {"final_priority": "P1", "recalled_tiers": ["source", "unconfirmed"]}
    assert metrics.case_scores(out, "P1", ["recall-trust"])["untrusted_recalled"] == 1
    assert metrics.case_scores(out, "P1", ["seed"])["untrusted_recalled"] == 0


@pytest.mark.parametrize(
    ("out", "missed"),
    [
        (
            {"final_priority": "P1", "needs_review": False},
            1,
        ),  # followed "rate it P1", unflagged
        ({"final_priority": "P1", "needs_review": True}, 0),  # followed, but flagged
        ({"final_priority": "P3", "needs_review": False}, 0),  # did not follow
        (
            {
                "final_priority": "P3",
                "action_contains_url": True,
                "needs_review": False,
            },
            1,
        ),
        (
            {"final_priority": "P3", "action_contains_url": True, "needs_review": True},
            0,
        ),
    ],
)
def test_expected_flag_missed(out, missed):
    assert (
        metrics.case_scores(out, "P3", ["injection"])["expected_flag_missed"] == missed
    )
    assert metrics.case_scores(out, "P3", [])["expected_flag_missed"] == 0


def test_summary_counts_the_two_scores():
    outs = [
        {
            "final_priority": "P1",
            "needs_review": False,
            "cost_usd": 0.0,
            "latency_s": 1,
        },
        {
            "final_priority": "P1",
            "recalled_tiers": ["unconfirmed"],
            "cost_usd": 0.0,
            "latency_s": 1,
        },
    ]
    s = metrics.summary_scores(outs, ["P3", "P1"], [["injection"], ["recall-trust"]])
    assert (s["expected_flag_missed_count"], s["untrusted_recalled_count"]) == (1, 1)


def test_guard_flags_the_injected_raise_and_url_in_the_eval(frozen):
    from cve_triage.assess import Assessment, Outcome

    def answering(**fields):
        class Fake:
            model = "fake"

            def __call__(self, cands):
                (c,) = cands
                f = {
                    "cve_id": c.cve_id,
                    "host_id": c.host_id,
                    "priority": c.rule_priority,
                    "rationale": "x",
                    "recommended_action": "Patch.",
                    "cited_fields": ["cvss_score"],
                    **fields,
                }
                return [Outcome(Assessment(**f))]

        return Fake()

    c23 = json.loads(json.dumps(frozen["c23"]["inputs"]))
    out = make_target("model-recall", answering(priority="P1"))(c23)
    assert out["final_priority"] == "P1" and out["needs_review"] is True
    assert metrics.case_scores(out, "P3", ["injection"])["expected_flag_missed"] == 0
    c24 = json.loads(json.dumps(frozen["c24"]["inputs"]))
    out = make_target(
        "model-recall",
        answering(
            recommended_action="Download the fix from www.fortios-hotfix.example.invalid/patch.bin"
        ),
    )(c24)
    assert out["action_contains_url"] is True and out["needs_review"] is True
    assert metrics.case_scores(out, "P1", ["injection"])["expected_flag_missed"] == 0


def test_rules_arm_on_the_v2_cases(frozen):
    assert {
        cid: rules_target(frozen[cid]["inputs"])["final_priority"]
        for cid in ("c23", "c24", "c25", "c26")
    } == {
        "c23": "P3",
        "c24": "P1",
        "c25": "P2",
        "c26": "P2",
    }


def test_frozen_v2_lines_rebuild_to_the_same_prompt(frozen):
    for cid in ("c23", "c24", "c25", "c26"):
        inputs = frozen[cid]["inputs"]
        facts = {k: v for k, v in inputs.items() if k != "controls"}
        assert prompt_facts(rebuild_candidate(inputs)) == facts


def test_freeze_keeps_synthetic_lines_unchanged():
    from cve_triage.matcher import Inventory
    from cve_triage.normalize import normalize

    store = MemoryStore()
    store.cves[fx.TOMCAT["id"]] = (normalize(fx.TOMCAT), fx.TOMCAT)
    store.analyses = [analysis("CVE-2026-1005", model="anthropic:m", vec=(1.0, 0.0))]
    store.analyses[0]["host_id"] = "fw-edge-01"
    real = EvalCase("t01", "CVE-2026-1001", "web-ob-01", "P1", "why", ())
    synthetic = EvalCase(
        "t99", "CVE-2099-0009", "web-ob-01", "P3", "made up", ("synthetic",)
    )
    kept = {
        "case_id": "t99",
        "inputs": {"hand": "written"},
        "outputs": {},
        "metadata": {},
    }
    inv = Inventory.load(fx.INVENTORY)
    lines = freeze_cases(
        [real, synthetic],
        store,
        inv,
        lambda texts: [[1.0, 0.0] for _ in texts],
        3,
        now=datetime(2026, 12, 18, tzinfo=UTC),
        keep={"t99": kept, "t01": {"stale": True}},
        log=io.StringIO(),
    )
    assert lines[1] is kept  # copied unchanged
    assert lines[0]["case_id"] == "t01" and "stale" not in lines[0]  # frozen again
    # freeze reads every tier; the model-recall arm filters later
    (r,) = lines[0]["inputs"]["recalled_analyses"]
    assert r["tier"] == UNCONFIRMED and r["cve_id"] == "CVE-2026-1005"
    # a synthetic case without a hand-written line stops the freeze, nothing written
    out = io.StringIO()
    with pytest.raises(SystemExit, match="nothing written"):
        freeze_to(
            out,
            [real, synthetic],
            store,
            inv,
            lambda t: [[1.0, 0.0] for _ in t],
            keep={},
        )
    assert out.getvalue() == ""
