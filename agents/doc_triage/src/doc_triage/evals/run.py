"""Run one arm over the eval dataset and record a LangSmith experiment.

    rules   a fixed word list and the asset match; no model call, cost 0, no provider key
    model   the production graph up to the rendered proposal: prompt, model, guard, rules

    python -m doc_triage.evals.run --arm rules --git-commit "$(git rev-parse HEAD)"
    python -m doc_triage.evals.run --arm model --git-commit "$(git rev-parse HEAD)"

The model arm runs 3 repetitions and prints the pass mark. Open findings come from a fixture, never from a
database. Model and prices come from DOCS_LLM_MODEL and TRIAGE_PRICE_IN_PER_MTOK / TRIAGE_PRICE_OUT_PER_MTOK.
CVE_INVENTORY names the plant inventory. The label never reaches the target."""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections.abc import Callable
from typing import Any, TextIO

from doc_triage import guard
from doc_triage.evals import baseline
from doc_triage.evals.cases import DATASET, fixture_findings, intake_time, to_document
from doc_triage.evals.metrics import (
    PASS_REPETITIONS,
    SUMMARY_KEYS,
    case_evaluator,
    case_scores,
    pass_mark,
    summary_scores,
)
from doc_triage.inventory import Inventory, load_inventory
from doc_triage.model import PROMPT_VERSION, LLMReader, Outcome, Reader, cost_usd
from doc_triage.run import build_graph
from doc_triage.settings import settings_from_env

RULES_ARM, MODEL_ARM = "rules", "model"
Target = Callable[[dict[str, Any]], dict[str, Any]]


def rules_target(inventory: Inventory) -> Target:
    def target(inputs: dict[str, Any]) -> dict[str, Any]:
        start = time.perf_counter()
        kind = baseline.doc_type(inputs["text"])
        return {
            "doc_type": kind,
            "next_step": baseline.next_step(kind, inputs["text"], inventory),
            "guard_result": None,
            "cost_usd": 0.0,
            "latency_s": round(time.perf_counter() - start, 3),
        }

    return target


def count_quotes(outcome: Outcome, text: str) -> tuple[int, int]:
    """Quotes in the raw answer, before the guard, and how many of them are in the document."""
    if outcome.answer is None:
        return 0, 0
    groups = guard.filled(outcome.answer).values()
    quotes = [f.quote for facts in groups for f in facts.values() if f.quote]
    return len(quotes), sum(guard.quote_found(q, text) for q in quotes)


def model_target(
    reader: Reader,
    inventory: Inventory,
    price_in: float | None = None,
    price_out: float | None = None,
) -> Target:
    def target(inputs: dict[str, Any]) -> dict[str, Any]:
        start = time.perf_counter()
        text = inputs["text"]
        graph = build_graph(
            to_document(inputs["case_id"], text),
            proposal_id=None,
            run_id=0,
            trace_id=None,
            intake=intake_time(text),
            store=None,
            bot=None,
            reader=reader,
            inventory=inventory,
            findings=fixture_findings,
        )
        state = graph.invoke({})
        o, verdict = state["outcome"], state["verdict"]
        quotes, found = count_quotes(o, text)
        return {
            "doc_type": state["checked"].doc_type,
            "next_step": state["decision"].next_step,
            "assets": [a.id for a in state["checked"].assets],
            "problems": state["decision"].problems,
            "answer": o.raw,
            "guard_result": verdict.result,
            "guard_reasons": verdict.reasons,
            "quotes": quotes,
            "quotes_found": found,
            "input_tokens": o.input_tokens,
            "output_tokens": o.output_tokens,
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
    reader: Reader | None = None,
) -> None:
    out = out or sys.stdout
    parser = argparse.ArgumentParser(prog="python -m doc_triage.evals.run")
    parser.add_argument("--arm", required=True, choices=(RULES_ARM, MODEL_ARM))
    parser.add_argument("--dataset", default=DATASET)
    parser.add_argument("--dataset-tag", default="latest")
    parser.add_argument(
        "--repetitions", type=int, help="default: 3 for model, 1 for rules"
    )
    parser.add_argument("--max-concurrency", type=int, default=2)
    parser.add_argument("--git-commit", default="unknown")
    args = parser.parse_args(argv)
    is_model = args.arm == MODEL_ARM
    repetitions = args.repetitions or (PASS_REPETITIONS if is_model else 1)

    settings = settings_from_env()
    inventory = load_inventory(settings.inventory)
    rules = rules_target(inventory)
    target, model = rules, RULES_ARM
    if is_model:
        if reader is None:
            if not os.getenv("ANTHROPIC_API_KEY"):
                raise SystemExit("ANTHROPIC_API_KEY is not set")
            reader = LLMReader(settings.model)
        target = model_target(reader, inventory, settings.price_in, settings.price_out)
        model = reader.model

    if client is None:
        from langsmith import Client

        client = Client()
    from langsmith import evaluate as langsmith_evaluate

    run_eval: Callable[..., Any] = evaluate or langsmith_evaluate
    results = run_eval(
        target,
        data=client.list_examples(dataset_name=args.dataset, as_of=args.dataset_tag),
        evaluators=[case_evaluator],
        experiment_prefix=f"doc-triage-{args.arm}",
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
    ids, outputs, labels, rules_correct = [], [], [], 0
    for row in results:
        inputs, label = row["example"].inputs, row["example"].outputs["label"]
        ids.append(inputs["case_id"])
        outputs.append(row["run"].outputs or {})
        labels.append(label)
        rules_correct += case_scores(rules(inputs), label)["step_correct"]
    if not outputs:
        raise SystemExit(f"dataset {args.dataset} has no examples")
    print(
        format_summary(args.arm, model, summary_scores(outputs, labels, repetitions)),
        file=out,
    )
    for i, o, label in zip(ids, outputs, labels):
        if o.get("next_step") != label["next_step"]:
            print(f"{i}: {o.get('next_step')}, label {label['next_step']}", file=out)
    if not is_model:
        return
    if repetitions != PASS_REPETITIONS:
        print(f"pass mark: needs {PASS_REPETITIONS} repetitions", file=out)
        return
    checks = pass_mark(ids, outputs, labels, rules_correct, repetitions)
    for text, ok in checks:
        print(f"{'ok  ' if ok else 'FAIL'} {text}", file=out)
    print(
        f"pass mark: {'passed' if all(ok for _, ok in checks) else 'failed'}", file=out
    )


if __name__ == "__main__":
    main()
