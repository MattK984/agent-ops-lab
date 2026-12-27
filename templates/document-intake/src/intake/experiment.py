"""Store the results of `eval --model` in LangSmith as an experiment, if there is a key for it.

The answers are there already, so nothing is asked twice. A dataset that differs from the files is left alone, and
then the run is not stored either: its scores would belong to other labels. A failure here changes nothing about
the printed result."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from intake.pack import Scoring
from intake.scoring import (
    REPETITIONS,
    Labelled,
    Scored,
    is_rejected,
    missed,
    wrongly_proposed,
)
from intake.settings import Prices


def _example(case: Labelled) -> dict[str, Any]:
    """The inputs hold the text only."""
    return {
        "inputs": {"text": case.document.text},
        "outputs": {"doc_type": case.doc_type, "step": case.step},
        "metadata": {"case": case.id},
    }


def _comparable(inputs: Any, outputs: Any) -> tuple[str, str]:
    return str(sorted((inputs or {}).items())), str(sorted((outputs or {}).items()))


def _output(r: Scored, prices: Prices) -> dict[str, Any]:
    known = r.input_tokens is not None and r.output_tokens is not None
    cost = (
        float(prices.cost(r.input_tokens or 0, r.output_tokens or 0))
        if known and not prices.problem
        else None
    )
    return {
        "doc_type": r.doc_type,
        "step": r.step,
        "reasons": list(r.reasons),
        "guard_result": r.guard_result,
        "answer": r.raw,
        "input_tokens": r.input_tokens,
        "output_tokens": r.output_tokens,
        "cost_usd": cost,
        "seconds": r.seconds,
    }


def _scores(s: Scoring, r: Scored) -> list[dict[str, Any]]:
    values = {
        "type_right": r.doc_type == r.case.doc_type,
        "step_right": r.right,
        f"wrongly_proposed_{s.never_wrong}": wrongly_proposed(s, r),
        f"missed_{s.never_missed}": missed(s, r),
        "rejected_by_guard": is_rejected(r),
    }
    return [{"key": key, "score": int(value)} for key, value in values.items()]


def _store(
    s: Scoring,
    cases: Sequence[Labelled],
    rows: Sequence[Scored],
    prices: Prices,
    client: Any,
    evaluate: Callable[..., Any],
) -> str:
    wanted = [_example(c) for c in cases]
    if not client.has_dataset(dataset_name=s.dataset):
        client.create_dataset(
            s.dataset,
            description="Labelled example documents of the document intake template",
        )
        client.create_examples(dataset_name=s.dataset, examples=wanted)
    examples = list(client.list_examples(dataset_name=s.dataset))
    if sorted(_comparable(e.inputs, e.outputs) for e in examples) != sorted(
        _comparable(e["inputs"], e["outputs"]) for e in wanted
    ):
        return (
            f"LangSmith: the dataset {s.dataset} differs from the files. Nothing was changed there, and this run was "
            "not stored."
        )
    waiting: dict[str, list[Scored]] = defaultdict(list)
    for r in rows:
        waiting[r.case.document.text].append(r)
    scored: dict[str, list[Scored]] = {text: list(rs) for text, rs in waiting.items()}

    def answered(inputs: dict[str, Any]) -> dict[str, Any]:
        r = waiting[inputs["text"]].pop(0)
        return _output(r, prices) | {"repetition": r.repetition}

    def score(run: Any, example: Any) -> dict[str, Any]:
        number = run.outputs["repetition"]
        r = next(x for x in scored[example.inputs["text"]] if x.repetition == number)
        return {"results": _scores(s, r)}

    results = evaluate(
        answered,
        data=examples,
        evaluators=[score],
        experiment_prefix=s.dataset,
        metadata={"model": rows[0].source, "prompt_version": rows[0].prompt_version},
        num_repetitions=REPETITIONS,
        max_concurrency=0,  # one after the other: the repetitions keep their order
        client=client,
    )
    return f"LangSmith: stored as the experiment {results.experiment_name}."


def store(
    s: Scoring,
    cases: Sequence[Labelled],
    rows: Sequence[Scored],
    prices: Prices,
    env: Mapping[str, str],
    client: Any = None,
    evaluate: Callable[..., Any] | None = None,
) -> str:
    """One line that says what happened there."""
    try:
        import langsmith

        client = client or langsmith.Client(
            api_url=env.get("LANGSMITH_ENDPOINT") or None,
            api_key=env.get("LANGSMITH_API_KEY"),
        )
        return _store(s, cases, rows, prices, client, evaluate or langsmith.evaluate)
    except Exception as exc:  # noqa: BLE001 - the result is printed already
        return f"LangSmith: this run was not stored ({type(exc).__name__})."
