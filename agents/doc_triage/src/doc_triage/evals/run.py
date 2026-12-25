"""Run one arm over the eval datasets and record a LangSmith experiment for each.

    rules         a fixed word list and the asset match; no model call, cost 0, no provider key; old cases only
    model         the production graph up to the rendered proposal, with the shared memory switched off
    model-memory  the production graph with the shared memory: the model reads, three rules use the memory
    model-judge   eval only: a second call of the same model picks the step from the facts and the memory

    python -m doc_triage.evals.run --arm rules --git-commit "$(git rev-parse HEAD)"
    python -m doc_triage.evals.run --arm model-memory --git-commit "$(git rev-parse HEAD)"

The model arms run 3 repetitions over both datasets: the 16 old cases and the 15 cases for the shared memory.
`model` and `model-memory` print their pass mark; `model-judge` has none. Open findings and the memory's answers
come from fixtures, never from a database or server. Model and prices come from DOCS_LLM_MODEL and
TRIAGE_PRICE_IN_PER_MTOK / TRIAGE_PRICE_OUT_PER_MTOK. CVE_INVENTORY names the plant inventory. The label never
reaches the target."""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, TextIO

from doc_triage import guard
from doc_triage.decide import GRANT
from doc_triage.evals import baseline
from doc_triage.evals.cases import (
    DATASET,
    DIFFERS,
    MEMORY_DATASET,
    case_memory,
    fixture_findings,
    intake_time,
    to_document,
)
from doc_triage.evals.judge import JUDGE_PROMPT_VERSION, Judge, LLMJudge
from doc_triage.evals.metrics import (
    PASS_REPETITIONS,
    SUMMARY_KEYS,
    case_evaluator,
    case_scores,
    is_m,
    is_old,
    memory_pass_mark,
    pass_mark,
    summary_scores,
)
from doc_triage.inventory import Inventory, load_inventory
from doc_triage.memory import off
from doc_triage.model import PROMPT_VERSION, LLMReader, Outcome, Reader, cost_usd
from doc_triage.run import build_graph
from doc_triage.settings import settings_from_env

RULES_ARM, MODEL_ARM = "rules", "model"
MEMORY_ARM, JUDGE_ARM = "model-memory", "model-judge"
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
    *,
    with_memory: bool = False,
    judge: Judge | None = None,
) -> Target:
    """The production graph up to the rendered proposal. With a `judge`, its step replaces that of the memory
    rules, and only where the step without the memory is `grant`."""

    def target(inputs: dict[str, Any]) -> dict[str, Any]:
        start = time.perf_counter()
        text, case_id = inputs["text"], inputs["case_id"]
        intake = intake_time(text)
        graph = build_graph(
            to_document(inputs["case_id"], text),
            proposal_id=None,
            run_id=0,
            trace_id=None,
            intake=intake,
            store=None,
            bot=None,
            reader=reader,
            inventory=inventory,
            findings=fixture_findings,
            memory=case_memory(case_id) if with_memory else off,
        )
        state = graph.invoke({})
        o, verdict, known = state["outcome"], state["verdict"], state["known"]
        quotes, found = count_quotes(o, text)
        step = state["decision"].next_step
        before = known.step_before if known else step
        tokens = [o.input_tokens, o.output_tokens]
        out = {
            "doc_type": state["checked"].doc_type,
            "next_step": step,
            "step_before": before,  # of the same reading, without the memory
            "memory": known and (known.reason or known.status),
            "rules": [r.rule for r in known.rules] if known else [],
            "assets": [a.id for a in state["checked"].assets],
            "problems": state["decision"].problems,
            "answer": o.raw,
            "guard_result": verdict.result,
            "guard_reasons": verdict.reasons,
            "quotes": quotes,
            "quotes_found": found,
        }
        if judge and known and before == GRANT:
            judged = judge(state["checked"], known, intake)
            out |= {"next_step": judged.next_step, "judge_reason": judged.reason}
            tokens = [
                tokens[0] + judged.input_tokens,
                tokens[1] + judged.output_tokens,
            ]
        return out | {
            "input_tokens": tokens[0],
            "output_tokens": tokens[1],
            "cost_usd": cost_usd(tokens[0], tokens[1], price_in, price_out),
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


@dataclass
class Rows:
    """The results of one or more datasets, in the order of the rows."""

    ids: list[str] = field(default_factory=list)
    outputs: list[dict[str, Any]] = field(default_factory=list)
    labels: list[dict[str, Any]] = field(default_factory=list)

    def add(self, other: Rows) -> None:
        self.ids += other.ids
        self.outputs += other.outputs
        self.labels += other.labels

    def only(self, wanted: Callable[[str], bool]) -> Rows:
        rows = zip(self.ids, self.outputs, self.labels)
        kept = [r for r in rows if wanted(r[0])]
        return Rows([r[0] for r in kept], [r[1] for r in kept], [r[2] for r in kept])


def differences(rows: Rows) -> list[str]:
    """Every wrong step, and every case whose question was not the stored one."""
    out = []
    for i, o, label in zip(rows.ids, rows.outputs, rows.labels):
        if o.get("next_step") != label["next_step"]:
            wrong = f"{i}: {o.get('next_step')}, label {label['next_step']}"
            if case_scores(o, label)["wrong_grant"]:
                wrong += " (wrong grant)"
            out.append(wrong)
        if o.get("memory") == DIFFERS:
            out.append(f"{i}: shared memory not asked, {DIFFERS}")
    return out


def by_group(rows: Rows, repetitions: int) -> list[str]:
    """The m-cases have a rule; the j-cases were written to need judgement and count in no pass mark."""
    out = []
    for name, group in (
        ("m", rows.only(is_m)),
        ("j", rows.only(lambda i: i[0] == "j")),
    ):
        scores = [case_scores(o, lab) for o, lab in zip(group.outputs, group.labels)]
        right, wrong = (
            round(sum(s[k] for s in scores) / repetitions, 2)
            for k in ("step_correct", "wrong_grant")
        )
        cases = len(set(group.ids))
        out.append(f"{name}-cases: {right} of {cases} correct, {wrong} wrong grants")
    return out


def print_checks(checks: list[tuple[str, bool]], out: TextIO) -> None:
    for text, ok in checks:
        print(f"{'ok  ' if ok else 'FAIL'} {text}", file=out)
    print(
        f"pass mark: {'passed' if all(ok for _, ok in checks) else 'failed'}", file=out
    )


def main(
    argv: list[str] | None = None,
    out: TextIO | None = None,
    client: Any = None,
    evaluate: Callable[..., Any] | None = None,
    reader: Reader | None = None,
    judge: Judge | None = None,
) -> None:
    out = out or sys.stdout
    parser = argparse.ArgumentParser(prog="python -m doc_triage.evals.run")
    arms = (RULES_ARM, MODEL_ARM, MEMORY_ARM, JUDGE_ARM)
    parser.add_argument("--arm", required=True, choices=arms)
    parser.add_argument(
        "--dataset", help="only this one; default: both, for rules the old cases"
    )
    parser.add_argument("--dataset-tag", default="latest")
    parser.add_argument(
        "--memory-dataset-tag", default="latest", help=f"version of {MEMORY_DATASET}"
    )
    parser.add_argument(
        "--repetitions", type=int, help="default: 3 for the model arms, 1 for rules"
    )
    parser.add_argument("--max-concurrency", type=int, default=2)
    parser.add_argument("--git-commit", default="unknown")
    args = parser.parse_args(argv)
    is_model = args.arm != RULES_ARM
    repetitions = args.repetitions or (PASS_REPETITIONS if is_model else 1)
    datasets = [args.dataset or DATASET]
    if is_model and not args.dataset:
        datasets.append(MEMORY_DATASET)

    settings = settings_from_env()
    inventory = load_inventory(settings.inventory)
    rules = rules_target(inventory)
    target, model = rules, RULES_ARM
    if is_model:
        if reader is None:
            if not os.getenv("ANTHROPIC_API_KEY"):
                raise SystemExit("ANTHROPIC_API_KEY is not set")
            reader = LLMReader(settings.model)
        if args.arm != JUDGE_ARM:
            judge = None
        elif judge is None:
            judge = LLMJudge(settings.model)
        target = model_target(
            reader,
            inventory,
            settings.price_in,
            settings.price_out,
            with_memory=args.arm != MODEL_ARM,
            judge=judge,
        )
        model = reader.model

    if client is None:
        from langsmith import Client

        client = Client()
    from langsmith import evaluate as langsmith_evaluate

    run_eval: Callable[..., Any] = evaluate or langsmith_evaluate
    every = Rows()
    texts: dict[str, dict[str, Any]] = {}  # inputs of the old cases, for the rules arm
    for dataset in datasets:
        is_memory_set = dataset == MEMORY_DATASET
        tag = args.memory_dataset_tag if is_memory_set else args.dataset_tag
        metadata = {
            "arm": args.arm,
            "model": model,
            "prompt_version": PROMPT_VERSION if is_model else None,
            "git_commit": args.git_commit,
            "dataset_tag": tag,
        }
        if judge:
            metadata["judge_prompt_version"] = JUDGE_PROMPT_VERSION
        results = run_eval(
            target,
            data=client.list_examples(dataset_name=dataset, as_of=tag),
            evaluators=[case_evaluator],
            experiment_prefix=f"doc-triage-{args.arm}",
            metadata=metadata,
            max_concurrency=args.max_concurrency,
            num_repetitions=repetitions,
            client=client,
        )
        rows = Rows()
        for row in results:
            rows.ids.append(row["example"].inputs["case_id"])
            rows.outputs.append(row["run"].outputs or {})
            rows.labels.append(row["example"].outputs["label"])
            if is_old(rows.ids[-1]):
                texts[rows.ids[-1]] = row["example"].inputs
        if not rows.ids:
            raise SystemExit(f"dataset {dataset} has no examples")
        scores = summary_scores(rows.outputs, rows.labels, repetitions)
        print(f"dataset {dataset}", file=out)
        print(format_summary(args.arm, model, scores), file=out)
        for text in differences(rows):
            print(text, file=out)
        if is_memory_set:
            for text in by_group(rows, repetitions):
                print(text, file=out)
        every.add(rows)
    if args.arm not in (MODEL_ARM, MEMORY_ARM):
        return
    if repetitions != PASS_REPETITIONS:
        print(f"pass mark: needs {PASS_REPETITIONS} repetitions", file=out)
        return
    if args.arm == MODEL_ARM:
        old = every.only(is_old)
        if not old.ids:
            print("pass mark: needs the 16 old cases", file=out)
            return
        rules_correct = sum(
            case_scores(rules(texts[i]), lab)["step_correct"]
            for i, lab in zip(old.ids, old.labels)
        )
        checks = pass_mark(old.ids, old.outputs, old.labels, rules_correct, repetitions)
    elif len(datasets) < 2:
        print("pass mark: needs both datasets", file=out)
        return
    else:
        checks = memory_pass_mark(every.ids, every.outputs, every.labels, repetitions)
    print_checks(checks, out)


if __name__ == "__main__":
    main()
