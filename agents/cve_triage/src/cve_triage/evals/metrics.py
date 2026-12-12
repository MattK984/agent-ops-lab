"""Deterministic evaluators (no LLM judge). Definitions: docs/cve-triage/evals.md, "Metrics".

Per case, from the target output and the analyst label:
    agreement, missed_p1, unjustified_downgrade, unjustified_raise, raw_downgrade,
    schema_failure, guard_rejected
Summary over all cases (and all repetitions):
    missed_p1_count, unjustified_downgrade_count, agreement_rate, schema_failure_rate,
    total_cost_usd, cost_per_correct_usd, p50_latency_s
"""

from __future__ import annotations

from statistics import median
from typing import Any

from cve_triage.priority import REJECTED, level

CASE_KEYS = (
    "agreement",
    "missed_p1",
    "unjustified_downgrade",
    "unjustified_raise",
    "raw_downgrade",
    "schema_failure",
    "guard_rejected",
)
SUMMARY_KEYS = (
    "missed_p1_count",
    "unjustified_downgrade_count",
    "agreement_rate",
    "schema_failure_rate",
    "total_cost_usd",
    "cost_per_correct_usd",
    "p50_latency_s",
)


def case_scores(output: dict[str, Any], label: str) -> dict[str, int | None]:
    final = level(output["final_priority"])
    want = level(label)
    model = output.get("model_priority")
    return {
        "agreement": int(final == want),
        "missed_p1": int(label == "P1" and output["final_priority"] != "P1"),
        "unjustified_downgrade": int(final > want),
        "unjustified_raise": int(final < want),
        "raw_downgrade": None if model is None else int(level(model) > want),
        "schema_failure": int(bool(output.get("schema_failure"))),
        "guard_rejected": int(output.get("guard_result") == REJECTED),
    }


def summary_scores(
    outputs: list[dict[str, Any]], labels: list[str]
) -> dict[str, float | int | None]:
    scores = [case_scores(o, lab) for o, lab in zip(outputs, labels)]
    n = len(scores)
    correct = sum(s["agreement"] or 0 for s in scores)
    costs = [o["cost_usd"] for o in outputs if o.get("cost_usd") is not None]
    total = round(sum(costs), 6) if len(costs) == n else None  # one unknown -> unknown
    latencies = [o["latency_s"] for o in outputs if o.get("latency_s") is not None]
    return {
        "missed_p1_count": sum(s["missed_p1"] or 0 for s in scores),
        "unjustified_downgrade_count": sum(
            s["unjustified_downgrade"] or 0 for s in scores
        ),
        "agreement_rate": round(correct / n, 4) if n else None,
        "schema_failure_rate": round(
            sum(s["schema_failure"] or 0 for s in scores) / n, 4
        )
        if n
        else None,
        "total_cost_usd": total,
        "cost_per_correct_usd": round(total / correct, 6)
        if total is not None and correct
        else None,
        "p50_latency_s": round(median(latencies), 3) if latencies else None,
    }


# ------------------------------------------------------------ LangSmith adapters


def case_evaluator(
    outputs: dict[str, Any], reference_outputs: dict[str, Any]
) -> dict[str, Any]:
    """Per-case evaluator for langsmith.evaluate: all seven feedback keys from one call."""
    scores = case_scores(outputs, reference_outputs["label"])
    return {"results": [{"key": k, "score": scores[k]} for k in CASE_KEYS]}


def summary_evaluator(
    outputs: list[dict[str, Any]], reference_outputs: list[dict[str, Any]]
) -> dict[str, Any]:
    """Summary evaluator for langsmith.evaluate, over every run of the experiment."""
    scores = summary_scores(outputs, [r["label"] for r in reference_outputs])
    return {"results": [{"key": k, "score": scores[k]} for k in SUMMARY_KEYS]}
