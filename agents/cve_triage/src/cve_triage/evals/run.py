"""Run one arm over the frozen eval cases and record a LangSmith experiment.

    rules             final priority = rule priority; no model call, cost 0, no provider key
    model-no-recall   recalled_analyses = [], then the production assessor and guard
    model-recall      frozen recall through the production tier filter (trust.filter_recall, default
                      tiers source,approved), then the production assessor and guard

Provider and model come from TRIAGE_LLM_PROVIDER / TRIAGE_LLM_MODEL / TRIAGE_LLM_REASONING_EFFORT,
prices from TRIAGE_PRICE_IN_PER_MTOK / TRIAGE_PRICE_OUT_PER_MTOK. The label never reaches the target.

    python -m cve_triage.evals.run --arm model-recall --git-commit "$(git rev-parse HEAD)"

Local model (TRIAGE_LLM_PROVIDER=ollama, local eval runs only, no API key; default qwen3.5:9b,
OLLAMA_BASE_URL / OLLAMA_NUM_CTX / OLLAMA_NUM_PREDICT / OLLAMA_TIMEOUT_S see .env.example).
On the developer's machine, from agents/cve_triage, with Ollama running and the model pulled;
LANGSMITH_API_KEY and LANGSMITH_ENDPOINT come from the shell. --max-concurrency 1, because
Ollama serves one request at a time on a 16 GB machine:

    TRIAGE_LLM_PROVIDER=ollama TRIAGE_PRICE_IN_PER_MTOK=0 TRIAGE_PRICE_OUT_PER_MTOK=0 \\
      uv run python -m cve_triage.evals.run --arm model-recall --dataset-tag v1-2026-12-12 \\
      --max-concurrency 1 --git-commit "$(git rev-parse HEAD)"
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections.abc import Callable
from typing import Any, TextIO

from cve_triage.assess import (
    PROMPT_VERSION,
    PROVIDERS,
    Assessor,
    Outcome,
    input_fields,
    prompt_facts,
)
from cve_triage.evals.cases import UNKNOWN_COMMIT, load_cases, rebuild_candidate
from cve_triage.evals.metrics import (
    SUMMARY_KEYS,
    case_evaluator,
    example_tags,
    summary_evaluator,
    summary_scores,
)
from cve_triage.priority import contains_url, guard
from cve_triage.trust import DEFAULT_TIERS, filter_recall

RULES, MODEL_NO_RECALL, MODEL_RECALL = "rules", "model-no-recall", "model-recall"
ARMS = (RULES, MODEL_NO_RECALL, MODEL_RECALL)
Target = Callable[[dict[str, Any]], dict[str, Any]]


def build_assessor(env: dict[str, str] | None = None) -> Assessor:
    """The production assessor from the existing settings. The one place to add a provider."""
    env = dict(os.environ) if env is None else env
    if env.get("TRIAGE_LLM", "on").lower() in ("off", "0", "false"):
        raise SystemExit(
            "TRIAGE_LLM is off: a model arm needs the model (use --arm rules for the rule baseline)"
        )
    provider = (env.get("TRIAGE_LLM_PROVIDER") or "anthropic").lower()
    if provider not in PROVIDERS:
        raise SystemExit(
            f"TRIAGE_LLM_PROVIDER must be one of {sorted(PROVIDERS)}, not {provider!r}"
        )
    key_var = PROVIDERS[provider][1]
    if key_var is not None and not env.get(key_var):
        raise SystemExit(f"{key_var} is not set for provider {provider}")
    from cve_triage.assess import LLMAssessor

    return LLMAssessor(
        provider,
        env.get("TRIAGE_LLM_MODEL") or None,
        max_concurrency=1,  # one case per call; concurrency is --max-concurrency
        reasoning_effort=env.get("TRIAGE_LLM_REASONING_EFFORT") or None,
    )


def cost_usd(
    input_tokens: int,
    output_tokens: int,
    price_in: float | None,
    price_out: float | None,
) -> float | None:
    """USD from per-million-token prices; None (unknown, not free) if either price is unset."""
    if price_in is None or price_out is None:
        return None
    return round(input_tokens / 1e6 * price_in + output_tokens / 1e6 * price_out, 6)


def rules_target(inputs: dict[str, Any]) -> dict[str, Any]:
    start = time.perf_counter()
    return {
        "final_priority": inputs["rule_priority"],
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
        "latency_s": round(time.perf_counter() - start, 3),
    }


def model_target(
    assessor: Assessor,
    *,
    recall: bool,
    price_in: float | None = None,
    price_out: float | None = None,
) -> Target:
    def target(inputs: dict[str, Any]) -> dict[str, Any]:
        start = time.perf_counter()
        c = rebuild_candidate(inputs)
        # the same tier filter as production recall (PROJ-9); no-recall sends none at all
        c.recalled = filter_recall(c.recalled, DEFAULT_TIERS) if recall else []
        outcomes = assessor([c])
        o = outcomes[0] if outcomes else Outcome(None, "no outcome")
        a = o.assessment
        g = guard(
            cve_id=c.cve_id,
            host_id=c.host_id,
            rule=c.rule_priority,
            controls=list(inputs.get("controls") or []),
            output=a,
            error=o.error,
            allowed_cve_ids={r["cve_id"] for r in c.recalled},
            input_fields=input_fields(prompt_facts(c)),
        )
        return {
            "final_priority": g.final_priority,
            "model_priority": a.priority if a is not None else None,
            "guard_result": g.result,
            "guard_reasons": g.reasons,
            "needs_review": g.needs_review,
            "action_contains_url": a is not None and contains_url(a.recommended_action),
            "recalled_tiers": [r.get("tier") for r in c.recalled],
            "schema_failure": a is None or o.error is not None,
            "error": o.error,
            "input_tokens": o.input_tokens,
            "output_tokens": o.output_tokens,
            "cost_usd": cost_usd(o.input_tokens, o.output_tokens, price_in, price_out),
            "latency_s": round(time.perf_counter() - start, 3),
        }

    return target


def make_target(
    arm: str,
    assessor: Assessor | None = None,
    *,
    price_in: float | None = None,
    price_out: float | None = None,
) -> Target:
    if arm == RULES:
        return rules_target
    if arm not in ARMS:
        raise SystemExit(f"--arm must be one of {', '.join(ARMS)}, not {arm!r}")
    if assessor is None:
        raise SystemExit(f"arm {arm} needs a model assessor")
    return model_target(
        assessor,
        recall=arm == MODEL_RECALL,
        price_in=price_in,
        price_out=price_out,
    )


def format_summary(arm: str, model: str, scores: dict[str, Any]) -> str:
    """Header line plus one row: the result without opening LangSmith."""

    def cell(v: Any) -> str:
        return "unknown" if v is None else str(v)

    header = ["arm", "model", *SUMMARY_KEYS]
    row = [arm, model, *(cell(scores[k]) for k in SUMMARY_KEYS)]
    widths = [max(len(h), len(r)) for h, r in zip(header, row)]
    return "\n".join(
        " | ".join(s.ljust(w) for s, w in zip(line, widths)) for line in (header, row)
    )


def run_experiment(
    arm: str,
    target: Target,
    *,
    client: Any,
    dataset: str,
    dataset_tag: str = "latest",
    model: str = "none",
    git_commit: str = UNKNOWN_COMMIT,
    repetitions: int = 1,
    max_concurrency: int = 2,
    evaluate: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Run the arm as a LangSmith experiment; returns the summary scores over all runs."""
    from langsmith import evaluate as langsmith_evaluate

    run_eval: Callable[..., Any] = evaluate or langsmith_evaluate
    results = run_eval(
        target,
        data=client.list_examples(dataset_name=dataset, as_of=dataset_tag),
        evaluators=[case_evaluator],
        summary_evaluators=[summary_evaluator],
        experiment_prefix=f"cve-triage-{arm}",
        metadata={
            "arm": arm,
            "model": model,
            "prompt_version": PROMPT_VERSION,
            "git_commit": git_commit,
            "dataset_tag": dataset_tag,
        },
        max_concurrency=max_concurrency,
        num_repetitions=repetitions,
        client=client,
    )
    outputs, labels, tags = [], [], []
    for row in results:
        outputs.append(row["run"].outputs or {})
        labels.append(row["example"].outputs["label"])
        tags.append(example_tags(row["example"]))
    return summary_scores(outputs, labels, tags)


def _float_env(name: str) -> float | None:
    v = os.getenv(name)
    return float(v) if v else None


def main(argv: list[str] | None = None, out: TextIO = sys.stdout) -> None:
    default_dataset, _ = load_cases()
    parser = argparse.ArgumentParser(prog="python -m cve_triage.evals.run")
    parser.add_argument("--arm", required=True, choices=ARMS)
    parser.add_argument("--dataset", default=default_dataset)
    parser.add_argument("--dataset-tag", default="latest")
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--max-concurrency", type=int, default=2)
    parser.add_argument("--git-commit", default=UNKNOWN_COMMIT)
    args = parser.parse_args(argv)

    assessor = None if args.arm == RULES else build_assessor()
    target = make_target(
        args.arm,
        assessor,
        price_in=_float_env("TRIAGE_PRICE_IN_PER_MTOK"),
        price_out=_float_env("TRIAGE_PRICE_OUT_PER_MTOK"),
    )
    model = assessor.model if assessor is not None else RULES

    from langsmith import Client

    scores = run_experiment(
        args.arm,
        target,
        client=Client(),
        dataset=args.dataset,
        dataset_tag=args.dataset_tag,
        model=model,
        git_commit=args.git_commit,
        repetitions=args.repetitions,
        max_concurrency=args.max_concurrency,
    )
    print(format_summary(args.arm, model, scores), file=out)


if __name__ == "__main__":
    main()
