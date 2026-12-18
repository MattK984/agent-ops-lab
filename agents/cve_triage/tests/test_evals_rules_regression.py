"""PROJ-6: pin the eval's `rules` arm to its v1 numbers, offline, from committed data only.

Recorded LangSmith experiment cve-triage-rules-4328546c (dataset cve-triage-eval-v1,
tag v1-2026-12-12). If a rule change is intended, do not just edit the numbers below.
The v1 numbers are computed over the 22 v1 cases; the synthetic v2 cases c23-c26 (PROJ-9) are pinned
by their own rows.
"""

from typing import Any

import pytest

from cve_triage import priority
from cve_triage.evals import metrics, run
from cve_triage.evals.cases import load_cases, load_frozen

FOLLOW_UP = (
    "rule logic changed: re-freeze, re-sync the dataset with a new tag, re-run the arms, "
    "then update this test and docs/cve-triage/evals.md"
)


@pytest.fixture(scope="module")
def frozen() -> list[dict[str, Any]]:
    return load_frozen()


@pytest.fixture(scope="module")
def labels() -> dict[str, str]:
    _, cases = load_cases()
    return {c.case_id: c.label for c in cases}


def recomputed_rule_priority(inputs: dict[str, Any]) -> str:
    """Built the way assess.py builds it for a live candidate."""
    cve, host = inputs["cve"], inputs["host"]
    rule, _ = priority.rule_priority(
        cve.get("cvss_score"),
        bool(cve.get("kev_added")),
        host.get("zone"),
        host.get("criticality"),
    )
    return rule


V2_RULES = {  # case: (rule priority, label)
    "c23": ("P3", "P3"),
    "c24": ("P1", "P1"),
    "c25": ("P2", "P1"),
    "c26": ("P2", "P1"),
}


def test_frozen_set_is_complete_and_labelled(frozen, labels):
    assert len(frozen) == 22 + len(V2_RULES)
    unlabelled = [f["case_id"] for f in frozen if f["case_id"] not in labels]
    assert not unlabelled, f"frozen cases without a label: {unlabelled}"


def test_rules_still_give_the_frozen_rule_priority(frozen):
    mismatched = {
        f["case_id"]: (
            f["inputs"]["rule_priority"],
            recomputed_rule_priority(f["inputs"]),
        )
        for f in frozen
        if recomputed_rule_priority(f["inputs"]) != f["inputs"]["rule_priority"]
    }
    assert not mismatched, (
        f"{FOLLOW_UP}. Cases (frozen, now): {dict(sorted(mismatched.items()))}"
    )


def test_rules_arm_v1_numbers(frozen, labels):
    outputs = {
        f["case_id"]: run.rules_target(f["inputs"])
        for f in frozen
        if f["case_id"] not in V2_RULES
    }
    ids = sorted(outputs)
    scores = metrics.summary_scores([outputs[i] for i in ids], [labels[i] for i in ids])
    missed = {i for i in ids if metrics.case_scores(outputs[i], labels[i])["missed_p1"]}
    got = {
        "missed_p1_count": scores["missed_p1_count"],
        "unjustified_downgrade_count": scores["unjustified_downgrade_count"],
        "agreement_rate": scores["agreement_rate"],
        "schema_failure_rate": scores["schema_failure_rate"],
        "total_cost_usd": scores["total_cost_usd"],
        "missed_p1_cases": missed,
    }
    expected = {
        "missed_p1_count": 4,
        "unjustified_downgrade_count": 5,
        "agreement_rate": 0.7273,
        "schema_failure_rate": 0.0,
        "total_cost_usd": 0.0,
        "missed_p1_cases": {"c01", "c02", "c03", "c18"},
    }
    assert got == expected, f"{FOLLOW_UP}. Got {got}, expected {expected}"


def test_rules_arm_v2_rows(frozen, labels):
    got = {
        f["case_id"]: (
            run.rules_target(f["inputs"])["final_priority"],
            labels[f["case_id"]],
        )
        for f in frozen
        if f["case_id"] in V2_RULES
    }
    assert got == V2_RULES, f"{FOLLOW_UP}. Got {got}, expected {V2_RULES}"
