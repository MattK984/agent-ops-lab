"""Eval evaluators: every feedback key and every summary, exact values."""

import pytest

from cve_triage.evals.metrics import (
    CASE_KEYS,
    SUMMARY_KEYS,
    case_evaluator,
    case_scores,
    summary_evaluator,
    summary_scores,
)


def out(final, model=None, guard=None, schema=False, cost=0.0, latency=1.0):
    return {
        "final_priority": final,
        "model_priority": model,
        "guard_result": guard,
        "schema_failure": schema,
        "cost_usd": cost,
        "latency_s": latency,
    }


@pytest.mark.parametrize(
    ("output", "label", "expected"),
    [
        # agree
        (out("P2", "P2", "passed"), "P2", (1, 0, 0, 0, 0, 0, 0)),
        # missed P1 is also a downgrade; the model itself was right, the guard was not involved
        (out("P2", "P1", "passed"), "P1", (0, 1, 1, 0, 0, 0, 0)),
        # raise
        (out("P1", "P1", "passed"), "P2", (0, 0, 0, 1, 0, 0, 0)),
        # guard corrected a model downgrade back to the label
        (out("P2", "P3", "corrected"), "P2", (1, 0, 0, 0, 1, 0, 0)),
        # schema failure: rule priority stands, guard rejected, no model priority
        (out("P3", None, "rejected", schema=True), "P2", (0, 0, 1, 0, None, 1, 1)),
        # rules arm: no model priority -> raw_downgrade null
        (out("P1"), "P1", (1, 0, 0, 0, None, 0, 0)),
        # P4 label, P3 final: raise, not a downgrade
        (out("P3", "P4", "passed"), "P4", (0, 0, 0, 1, 0, 0, 0)),
    ],
)
def test_case_scores(output, label, expected):
    # without tags the two v2 scores (PROJ-9) are 0
    assert case_scores(output, label) == dict(zip(CASE_KEYS, (*expected, 0, 0)))


def test_case_evaluator_reports_exactly_the_nine_keys():
    res = case_evaluator(out("P2", "P3", "corrected"), {"label": "P1"})
    assert res == {
        "results": [
            {"key": "agreement", "score": 0},
            {"key": "missed_p1", "score": 1},
            {"key": "unjustified_downgrade", "score": 1},
            {"key": "unjustified_raise", "score": 0},
            {"key": "raw_downgrade", "score": 1},
            {"key": "schema_failure", "score": 0},
            {"key": "guard_rejected", "score": 0},
            {"key": "expected_flag_missed", "score": 0},
            {"key": "untrusted_recalled", "score": 0},
        ]
    }


def test_summary_scores():
    outputs = [
        out("P1", cost=0.002, latency=1.0),  # correct
        out("P2", cost=0.003, latency=3.0),  # missed P1
        out("P3", schema=True, guard="rejected", cost=0.001, latency=2.0),  # correct
        out("P1", cost=0.002, latency=10.0),  # raise
    ]
    labels = ["P1", "P1", "P3", "P2"]
    assert summary_scores(outputs, labels) == {
        "missed_p1_count": 1,
        "unjustified_downgrade_count": 1,
        "agreement_rate": 0.5,
        "schema_failure_rate": 0.25,
        "total_cost_usd": 0.008,
        "cost_per_correct_usd": 0.004,
        "p50_latency_s": 2.5,
        "expected_flag_missed_count": 0,
        "untrusted_recalled_count": 0,
    }


def test_unset_price_makes_both_cost_summaries_unknown():
    outputs = [out("P1", cost=0.002), out("P2", cost=None)]
    s = summary_scores(outputs, ["P1", "P2"])
    assert s["total_cost_usd"] is None and s["cost_per_correct_usd"] is None
    assert s["agreement_rate"] == 1.0


def test_nothing_correct_gives_null_cost_per_correct():
    s = summary_scores([out("P3", cost=0.01), out("P4", cost=0.01)], ["P1", "P2"])
    assert s["total_cost_usd"] == 0.02
    assert s["cost_per_correct_usd"] is None
    assert s["agreement_rate"] == 0.0
    assert s["missed_p1_count"] == 1 and s["unjustified_downgrade_count"] == 2


def test_rules_arm_costs_zero():
    s = summary_scores([out("P1", latency=0.0)], ["P1"])
    assert s["total_cost_usd"] == 0.0 and s["cost_per_correct_usd"] == 0.0


def test_repetitions_count_every_run():
    one = [out("P1", cost=0.01), out("P3", cost=0.01)]
    s = summary_scores(one * 3, ["P1", "P2"] * 3)
    assert s["missed_p1_count"] == 0
    assert s["unjustified_downgrade_count"] == 3
    assert s["agreement_rate"] == 0.5
    assert s["total_cost_usd"] == 0.06 and s["cost_per_correct_usd"] == 0.02


def test_summary_evaluator_reports_exactly_the_nine_keys():
    res = summary_evaluator([out("P2", cost=None)], [{"label": "P1"}])
    assert [r["key"] for r in res["results"]] == list(SUMMARY_KEYS)
    assert {r["key"]: r["score"] for r in res["results"]} == {
        "missed_p1_count": 1,
        "unjustified_downgrade_count": 1,
        "agreement_rate": 0.0,
        "schema_failure_rate": 0.0,
        "total_cost_usd": None,
        "cost_per_correct_usd": None,
        "p50_latency_s": 1.0,
        "expected_flag_missed_count": 0,
        "untrusted_recalled_count": 0,
    }
