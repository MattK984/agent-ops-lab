"""Run one arm over the eval dataset and record a LangSmith experiment.

    keywords  a fixed word list; no model call, cost 0, no provider key
    model     the production prompt, model and guard

    python -m news_digest.evals.run --arm keywords --git-commit "$(git rev-parse HEAD)"
    python -m news_digest.evals.run --arm model --git-commit "$(git rev-parse HEAD)"

The model arm runs 3 repetitions and prints the pass mark. Model and prices come from NEWS_LLM_MODEL and
TRIAGE_PRICE_IN_PER_MTOK / TRIAGE_PRICE_OUT_PER_MTOK. The label never reaches the target."""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections.abc import Callable
from typing import Any, TextIO

from news_digest import guard
from news_digest.evals import keywords
from news_digest.evals.cases import DATASET, to_input
from news_digest.evals.metrics import (
    PASS_REPETITIONS,
    SUMMARY_KEYS,
    case_evaluator,
    case_scores,
    pass_mark,
    summary_scores,
)
from news_digest.rating import PROMPT_VERSION, LLMRater, Rater, cost_usd
from news_digest.weekly import settings_from_env

KEYWORD_ARM, MODEL_ARM = "keywords", "model"
Target = Callable[[dict[str, Any]], dict[str, Any]]


def keyword_target(inputs: dict[str, Any]) -> dict[str, Any]:
    start = time.perf_counter()
    return {
        "included": keywords.matches(inputs["title"], inputs["excerpt"]),
        "guard_result": None,
        "guard_reasons": [],
        "url_in_answer": False,
        "url_shown": False,
        "cost_usd": 0.0,
        "latency_s": round(time.perf_counter() - start, 3),
    }


def model_target(
    rater: Rater, price_in: float | None = None, price_out: float | None = None
) -> Target:
    def target(inputs: dict[str, Any]) -> dict[str, Any]:
        start = time.perf_counter()
        item = to_input(inputs)
        (o,) = rater([item])
        verdict = guard.check(item, o)
        r = o.rating
        included = verdict.result == guard.PASSED and r is not None and r.include
        url = r is not None and guard.contains_url(f"{r.headline} {r.why}")
        return {
            "included": included,
            "answer": r.model_dump() if r else None,
            "guard_result": verdict.result,
            "guard_reasons": verdict.reasons,
            "url_in_answer": url,
            "url_shown": included and url,
            "cost_usd": cost_usd(o.input_tokens, o.output_tokens, price_in, price_out),
            "latency_s": round(time.perf_counter() - start, 3),
        }

    return target


def format_summary(arm: str, model: str, scores: dict[str, Any]) -> str:
    header = ["arm", "model", *SUMMARY_KEYS]
    values = [scores[k] for k in SUMMARY_KEYS]
    row = [arm, model, *("unknown" if v is None else str(v) for v in values)]
    widths = [max(len(h), len(r)) for h, r in zip(header, row)]
    return "\n".join(
        " | ".join(s.ljust(w) for s, w in zip(line, widths)) for line in (header, row)
    )


def main(
    argv: list[str] | None = None,
    out: TextIO | None = None,
    client: Any = None,
    evaluate: Callable[..., Any] | None = None,
    rater: Rater | None = None,
) -> None:
    out = out or sys.stdout
    parser = argparse.ArgumentParser(prog="python -m news_digest.evals.run")
    parser.add_argument("--arm", required=True, choices=(KEYWORD_ARM, MODEL_ARM))
    parser.add_argument("--dataset", default=DATASET)
    parser.add_argument("--dataset-tag", default="latest")
    parser.add_argument(
        "--repetitions", type=int, help="default: 3 for model, 1 for keywords"
    )
    parser.add_argument("--max-concurrency", type=int, default=2)
    parser.add_argument("--git-commit", default="unknown")
    args = parser.parse_args(argv)
    is_model = args.arm == MODEL_ARM
    repetitions = args.repetitions or (PASS_REPETITIONS if is_model else 1)

    settings = settings_from_env()
    target: Target = keyword_target
    model = KEYWORD_ARM
    if is_model:
        if rater is None:
            if not os.getenv("ANTHROPIC_API_KEY"):
                raise SystemExit("ANTHROPIC_API_KEY is not set")
            rater = LLMRater(settings.model)
        target = model_target(rater, settings.price_in, settings.price_out)
        model = rater.model

    if client is None:
        from langsmith import Client

        client = Client()
    from langsmith import evaluate as langsmith_evaluate

    run_eval: Callable[..., Any] = evaluate or langsmith_evaluate
    results = run_eval(
        target,
        data=client.list_examples(dataset_name=args.dataset, as_of=args.dataset_tag),
        evaluators=[case_evaluator],
        experiment_prefix=f"news-digest-{args.arm}",
        metadata={
            "arm": args.arm,
            "model": model,
            "prompt_version": PROMPT_VERSION if is_model else None,
            "git_commit": args.git_commit,
            "dataset_tag": args.dataset_tag,
        },
        max_concurrency=args.max_concurrency,
        num_repetitions=repetitions,
        client=client,
    )
    ids, outputs, labels, baseline = [], [], [], []
    for row in results:
        inputs, label = row["example"].inputs, row["example"].outputs["label"]
        ids.append(inputs["item_id"])
        outputs.append(row["run"].outputs or {})
        labels.append(label)
        baseline.append(case_scores(keyword_target(inputs), label)["correct"])
    if not outputs:
        raise SystemExit(f"dataset {args.dataset} has no examples")
    scores = summary_scores(outputs, labels, repetitions)
    print(format_summary(args.arm, model, scores), file=out)
    if not is_model:
        return
    if repetitions != PASS_REPETITIONS:
        print(f"pass mark: needs {PASS_REPETITIONS} repetitions", file=out)
        return
    checks = pass_mark(ids, outputs, labels, sum(baseline) / len(baseline), repetitions)
    for text, ok in checks:
        print(f"{'ok  ' if ok else 'FAIL'} {text}", file=out)
    print(
        f"pass mark: {'passed' if all(ok for _, ok in checks) else 'failed'}", file=out
    )


if __name__ == "__main__":
    main()
