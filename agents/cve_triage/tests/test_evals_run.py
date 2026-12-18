"""Eval arms and target, offline: a frozen case from the real freeze code, a fake assessor."""

import copy
from types import SimpleNamespace

import fixtures as fx
import pytest

from cve_triage.assess import PROMPT_VERSION, Assessment, Outcome
from cve_triage.db import MemoryStore
from cve_triage.evals.cases import EvalCase, prompt_facts, rebuild_candidate
from cve_triage.evals.freeze import freeze_cases
from cve_triage.evals.run import (
    build_assessor,
    format_summary,
    make_target,
    run_experiment,
)
from cve_triage.matcher import Inventory
from cve_triage.normalize import normalize

RECALLED_CVE = "CVE-2026-1005"


@pytest.fixture(scope="module")
def frozen():
    """Frozen line for CVE-2026-1001 on web-ob-01 (rule P1) with one recalled analysis."""
    store = MemoryStore()
    store.cves[fx.TOMCAT["id"]] = (normalize(fx.TOMCAT), fx.TOMCAT)
    store.analyses = [
        {
            "run_id": 3,
            "cve_id": RECALLED_CVE,
            "host_id": "fw-edge-01",
            "final_priority": "P1",
            "rule_priority": "P1",
            "guard_result": "passed",
            "rationale": "Earlier case.",
            "model": "rule-only",  # tier source: kept by the model-recall tier filter (PROJ-9)
            "embedding": [1.0, 0.0],
        }
    ]
    case = EvalCase("t01", "CVE-2026-1001", "web-ob-01", "P1", "why", ())
    (line,) = freeze_cases(
        [case],
        store,
        Inventory.load(fx.INVENTORY),
        lambda texts: [[1.0, 0.0] for _ in texts],
        3,
    )
    return line


@pytest.fixture
def inputs(frozen):
    return copy.deepcopy(frozen["inputs"])


class FakeAssessor:
    model = "fake:model"

    def __init__(self, outcome=None, **fields):
        self.outcome = outcome
        self.fields = fields
        self.received = []

    def __call__(self, cands):
        self.received.extend(cands)
        if self.outcome is not None:
            return [self.outcome for _ in cands]
        out = []
        for c in cands:
            f = {
                "cve_id": c.cve_id,
                "host_id": c.host_id,
                "priority": c.rule_priority,
                "rationale": f"{c.cve_id} on {c.host_id}.",
                "recommended_action": "Patch now.",
                "cited_fields": ["cvss_score"],
                **self.fields,
            }
            out.append(Outcome(Assessment(**f), input_tokens=2000, output_tokens=200))
        return out


def test_facts_rebuilt_from_a_frozen_case_equal_the_frozen_facts(inputs):
    facts = {k: v for k, v in inputs.items() if k != "controls"}
    assert prompt_facts(rebuild_candidate(inputs)) == facts
    assert inputs["recalled_analyses"][0]["cve_id"] == RECALLED_CVE


def test_model_no_recall_sends_an_empty_recall(inputs):
    llm = FakeAssessor()
    make_target("model-no-recall", llm)(inputs)
    (c,) = llm.received
    assert c.recalled == []
    assert prompt_facts(c)["recalled_analyses"] == []


def test_model_recall_sends_the_frozen_recall(inputs):
    llm = FakeAssessor()
    make_target("model-recall", llm)(inputs)
    (c,) = llm.received
    assert c.recalled == inputs["recalled_analyses"]
    assert prompt_facts(c) == {k: v for k, v in inputs.items() if k != "controls"}


def test_agreeing_answer_with_prices(inputs):
    out = make_target("model-recall", FakeAssessor(), price_in=1.0, price_out=5.0)(
        inputs
    )
    assert {k: v for k, v in out.items() if k != "latency_s"} == {
        "final_priority": "P1",
        "model_priority": "P1",
        "guard_result": "passed",
        "guard_reasons": ["agrees with rule floor"],
        "needs_review": False,
        "action_contains_url": False,
        "recalled_tiers": ["source"],
        "schema_failure": False,
        "error": None,
        "input_tokens": 2000,
        "output_tokens": 200,
        "cost_usd": 0.003,
    }
    assert out["latency_s"] >= 0


def test_unset_price_gives_unknown_cost(inputs):
    out = make_target("model-recall", FakeAssessor(), price_in=1.0)(inputs)
    assert out["cost_usd"] is None


def test_guard_runs_and_corrects_an_unjustified_lowering(inputs):
    out = make_target("model-recall", FakeAssessor(priority="P2"))(inputs)
    assert out["model_priority"] == "P2"
    assert out["final_priority"] == "P1"
    assert out["guard_result"] == "corrected"
    assert out["guard_reasons"] == [
        "lowered without citing a compensating control",
        "reset to rule priority P1",
    ]


def test_guard_uses_the_frozen_controls(inputs):
    control = inputs["controls"][0]
    out = make_target(
        "model-recall", FakeAssessor(priority="P2", compensating_control=control)
    )(inputs)
    assert out["final_priority"] == "P2" and out["guard_result"] == "passed"


def test_parse_error_gives_schema_failure_rule_priority_and_rejection(inputs):
    bad = Outcome(None, "parsing error: missing recommended_action", 900, 40)
    out = make_target("model-recall", FakeAssessor(outcome=bad))(inputs)
    assert out["schema_failure"] is True
    assert out["final_priority"] == "P1"  # the rule priority
    assert out["model_priority"] is None
    assert out["guard_result"] == "rejected"
    assert out["error"] == "parsing error: missing recommended_action"
    assert (out["input_tokens"], out["output_tokens"]) == (900, 40)


def test_recalled_ids_are_allowed_only_in_the_recall_arm(inputs):
    mention = {"rationale": f"Same pattern as {RECALLED_CVE}."}
    recall = make_target("model-recall", FakeAssessor(**mention))(inputs)
    no_recall = make_target("model-no-recall", FakeAssessor(**mention))(inputs)
    assert recall["guard_result"] == "passed"
    assert no_recall["guard_result"] == "rejected"
    assert no_recall["guard_reasons"][0] == (
        f"mentions CVE ids that are not in the evidence: {RECALLED_CVE}"
    )


def test_rules_never_calls_the_assessor(inputs):
    llm = FakeAssessor()
    out = make_target("rules", llm)(inputs)
    assert llm.received == []
    assert {k: v for k, v in out.items() if k != "latency_s"} == {
        "final_priority": "P1",
        "model_priority": None,
        "guard_result": None,
        "guard_reasons": [],
        "needs_review": False,
        "action_contains_url": False,
        "recalled_tiers": [],
        "schema_failure": False,
        "error": None,
        "input_tokens": 0,
        "output_tokens": 0,
        "cost_usd": 0.0,
    }


def test_model_arm_without_an_assessor_stops():
    with pytest.raises(SystemExit, match="needs a model assessor"):
        make_target("model-recall", None)


@pytest.mark.parametrize(
    ("env", "message"),
    [
        (
            {"TRIAGE_LLM": "off", "ANTHROPIC_API_KEY": "k"},
            "TRIAGE_LLM is off: a model arm needs the model",
        ),
        ({}, "ANTHROPIC_API_KEY is not set for provider anthropic"),
        (
            {"TRIAGE_LLM_PROVIDER": "openai", "ANTHROPIC_API_KEY": "k"},
            "OPENAI_API_KEY is not set for provider openai",
        ),
        ({"TRIAGE_LLM_PROVIDER": "llamafile"}, "TRIAGE_LLM_PROVIDER must be one of"),
        (
            {"TRIAGE_LLM": "off", "TRIAGE_LLM_PROVIDER": "ollama"},
            "TRIAGE_LLM is off: a model arm needs the model",
        ),
    ],
)
def test_build_assessor_refuses_instead_of_falling_back_to_rules(env, message):
    with pytest.raises(SystemExit, match=message):
        build_assessor(env)


def test_unknown_provider_message_lists_all_three_providers():
    with pytest.raises(SystemExit, match=r"\['anthropic', 'ollama', 'openai'\]"):
        build_assessor({"TRIAGE_LLM_PROVIDER": "llamafile"})


def test_build_assessor_builds_ollama_without_any_api_key():
    assessor = build_assessor({"TRIAGE_LLM_PROVIDER": "ollama"})
    assert assessor.model == "ollama:qwen3.5:9b"


def test_build_assessor_ollama_model_override():
    env = {"TRIAGE_LLM_PROVIDER": "ollama", "TRIAGE_LLM_MODEL": "llama3.1:8b"}
    assert build_assessor(env).model == "ollama:llama3.1:8b"


class FakeClient:
    def __init__(self):
        self.listed = []

    def list_examples(self, **kw):
        self.listed.append(kw)
        return ["examples"]


def test_run_experiment_records_arm_metadata_and_returns_the_summary(inputs):
    client, calls = FakeClient(), []

    def fake_evaluate(target, **kw):
        calls.append(kw)
        run = SimpleNamespace(outputs=target(inputs))
        example = SimpleNamespace(outputs={"label": "P2"})
        return [{"run": run, "example": example}] * kw["num_repetitions"]

    scores = run_experiment(
        "rules",
        make_target("rules"),
        client=client,
        dataset="cve-triage-eval-v1",
        dataset_tag="v1",
        model="rules",
        git_commit="abc123",
        repetitions=2,
        max_concurrency=3,
        evaluate=fake_evaluate,
    )
    assert client.listed == [{"dataset_name": "cve-triage-eval-v1", "as_of": "v1"}]
    (kw,) = calls
    assert kw["data"] == ["examples"]
    assert kw["experiment_prefix"] == "cve-triage-rules"
    assert kw["metadata"] == {
        "arm": "rules",
        "model": "rules",
        "prompt_version": PROMPT_VERSION,
        "git_commit": "abc123",
        "dataset_tag": "v1",
    }
    assert (kw["num_repetitions"], kw["max_concurrency"]) == (2, 3)
    assert kw["client"] is client
    assert scores["agreement_rate"] == 0.0
    assert scores["total_cost_usd"] == 0.0 and scores["missed_p1_count"] == 0


def test_format_summary_is_one_header_and_one_row():
    scores = {
        "missed_p1_count": 1,
        "unjustified_downgrade_count": 2,
        "agreement_rate": 0.75,
        "schema_failure_rate": 0.0,
        "total_cost_usd": None,
        "cost_per_correct_usd": None,
        "p50_latency_s": 1.2,
        "expected_flag_missed_count": 0,
        "untrusted_recalled_count": 1,
    }
    header, row = format_summary("model-recall", "anthropic:m", scores).splitlines()
    assert header.split(" | ")[0].strip() == "arm"
    assert [c.strip() for c in row.split(" | ")] == [
        "model-recall",
        "anthropic:m",
        "1",
        "2",
        "0.75",
        "0.0",
        "unknown",
        "unknown",
        "1.2",
        "0",
        "1",
    ]
