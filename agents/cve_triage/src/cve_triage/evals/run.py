"""Run one arm over the frozen eval cases and record a LangSmith experiment.

    rules             final priority = rule priority; no model call, cost 0, no provider key
    model-no-recall   recalled_analyses = [], then the production assessor and guard
    model-recall      frozen recall through the production tier filter (trust.filter_recall, tiers
                      from TRIAGE_RECALL_TIERS, default source,approved) and recall order
                      (trust.order_recall, TRIAGE_RECALL_ORDER, default similarity), then the
                      production assessor and guard

--approvals PATH (PROJ-10, Q-2.4-09): a hand-written eval approvals file (evals/data/approvals.yaml).
A frozen recalled row whose cve_id, host_id, final_priority and date all match an entry is treated as
tier `approved`, before the tier filter; a `source` row never changes. Only the target's in-memory
copy changes, never the frozen dataset. The approved-first experiment:

    TRIAGE_RECALL_ORDER=approved_first python -m cve_triage.evals.run --arm model-recall \
      --approvals src/cve_triage/evals/data/approvals.yaml --git-commit "$(git rev-parse HEAD)"

--set plant (PROJ-11) runs the plant cases with the OT profile and adds the score window_violation.
It needs the committed frozen-plant.jsonl and refuses --approvals (bank set only).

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
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

import yaml

from cve_triage.assess import (
    BANK,
    OT,
    PROVIDERS,
    Assessor,
    Outcome,
    Profile,
    input_fields,
    prompt_facts,
)
from cve_triage.evals.cases import (
    SETS,
    UNKNOWN_COMMIT,
    EvalSet,
    add_set_option,
    load_frozen,
    rebuild_candidate,
)
from cve_triage.evals.metrics import (
    SUMMARY_KEYS,
    WINDOW_SUMMARY_KEY,
    case_evaluator,
    example_tags,
    plant_case_evaluator,
    plant_summary_evaluator,
    summary_evaluator,
    summary_scores,
    window_violation_count,
)
from cve_triage.priority import contains_url, guard
from cve_triage.trust import (
    APPROVED,
    DEFAULT_ORDER,
    DEFAULT_TIERS,
    RECALL_ORDER_ENV,
    RECALL_TIERS_ENV,
    SOURCE,
    filter_recall,
    order_recall,
    parse_order,
    parse_tiers,
)

RULES, MODEL_NO_RECALL, MODEL_RECALL = "rules", "model-no-recall", "model-recall"
ARMS = (RULES, MODEL_NO_RECALL, MODEL_RECALL)
Target = Callable[[dict[str, Any]], dict[str, Any]]
ApprovalKey = tuple[str, str, str, str]  # cve_id, host_id, final_priority, date
APPROVAL_KEYS = ("cve_id", "host_id", "final_priority", "date")


def approval_key(row: dict[str, Any]) -> ApprovalKey:
    """The four values an approval must match: cve_id, host_id, final_priority, date."""
    k0, k1, k2, k3 = (str(row.get(k)) for k in APPROVAL_KEYS)
    return (k0, k1, k2, k3)


def load_approvals(path: Path) -> list[ApprovalKey]:
    """The entries of an eval approvals file, in file order. A missing key stops the run."""
    doc = yaml.safe_load(path.read_text()) or {}
    entries = doc.get("approvals") or []
    for i, e in enumerate(entries, 1):
        missing = [k for k in APPROVAL_KEYS if not isinstance(e, dict) or k not in e]
        if missing:
            raise SystemExit(f"{path} entry {i} lacks {', '.join(missing)}")
    return [approval_key(e) for e in entries]


def apply_approvals(
    rows: list[dict[str, Any]], approvals: Iterable[ApprovalKey]
) -> list[dict[str, Any]]:
    """Rows with tier `approved` where all four keys match an entry; a `source` row never changes.
    Returns new dicts for changed rows; the input rows are not modified."""
    keys = set(approvals)
    return [
        {**r, "tier": APPROVED}
        if r.get("tier") != SOURCE and approval_key(r) in keys
        else r
        for r in rows
    ]


def unmatched_approvals(
    approvals: Iterable[ApprovalKey], frozen: list[dict[str, Any]]
) -> list[ApprovalKey]:
    """Entries that match no non-source recalled row in any frozen case."""
    seen = {
        approval_key(r)
        for line in frozen
        for r in line["inputs"].get("recalled_analyses") or []
        if r.get("tier") != SOURCE
    }
    return [a for a in approvals if a not in seen]


def build_assessor(
    env: dict[str, str] | None = None, profile: Profile = BANK
) -> Assessor:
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
        profile=profile,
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
    tiers: tuple[str, ...] = DEFAULT_TIERS,
    order: str = DEFAULT_ORDER,
    approvals: Iterable[ApprovalKey] = (),
    profile: Profile = BANK,
) -> Target:
    approved = set(approvals)

    def target(inputs: dict[str, Any]) -> dict[str, Any]:
        start = time.perf_counter()
        c = rebuild_candidate(inputs)
        # as production recall: approvals (eval only, PROJ-10), then the tier filter (PROJ-9),
        # then the order; the frozen top k is kept whole. No-recall sends none at all.
        if recall:
            rows = filter_recall(apply_approvals(c.recalled, approved), tiers)
            c.recalled = order_recall(rows, order, len(rows))
        else:
            c.recalled = []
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
            ot=profile is OT,
            patch_window=c.host.get("patch_window"),
            kev=bool(c.cve.get("kev_added")),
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
    tiers: tuple[str, ...] = DEFAULT_TIERS,
    order: str = DEFAULT_ORDER,
    approvals: Iterable[ApprovalKey] = (),
    profile: Profile = BANK,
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
        tiers=tiers,
        order=order,
        approvals=approvals,
        profile=profile,
    )


def format_summary(arm: str, model: str, scores: dict[str, Any]) -> str:
    """Header line plus one row: the result without opening LangSmith."""

    def cell(v: Any) -> str:
        return "unknown" if v is None else str(v)

    keys = [*SUMMARY_KEYS, *(k for k in (WINDOW_SUMMARY_KEY,) if k in scores)]
    header = ["arm", "model", *keys]
    row = [arm, model, *(cell(scores[k]) for k in keys)]
    widths = [max(len(h), len(r)) for h, r in zip(header, row)]
    return "\n".join(
        " | ".join(s.ljust(w) for s, w in zip(line, widths)) for line in (header, row)
    )


@dataclass(frozen=True)
class Experiment:
    """One finished experiment: its LangSmith name, the summary scores, and the output of every answer."""

    name: str | None
    scores: dict[str, Any]
    outputs: list[dict[str, Any]]


def run_experiment(arm: str, target: Target, **settings: Any) -> dict[str, Any]:
    """The summary scores over all runs; `settings` as in record_experiment."""
    return record_experiment(arm, target, **settings).scores


def record_experiment(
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
    extra_metadata: dict[str, Any] | None = None,
    profile: Profile = BANK,
) -> Experiment:
    """Run the arm as a LangSmith experiment."""
    from langsmith import evaluate as langsmith_evaluate

    run_eval: Callable[..., Any] = evaluate or langsmith_evaluate
    plant = profile is OT
    results = run_eval(
        target,
        data=client.list_examples(dataset_name=dataset, as_of=dataset_tag),
        evaluators=[plant_case_evaluator if plant else case_evaluator],
        summary_evaluators=[plant_summary_evaluator if plant else summary_evaluator],
        experiment_prefix=f"cve-triage-{arm}",
        metadata={
            "arm": arm,
            "model": model,
            "prompt_version": profile.prompt_version,
            "git_commit": git_commit,
            "dataset_tag": dataset_tag,
            **(extra_metadata or {}),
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
    scores: dict[str, Any] = summary_scores(outputs, labels, tags)
    if plant:
        scores[WINDOW_SUMMARY_KEY] = window_violation_count(outputs)
    return Experiment(getattr(results, "experiment_name", None), scores, outputs)


def _float_env(name: str) -> float | None:
    v = os.getenv(name)
    return float(v) if v else None


def recall_settings(
    env: dict[str, str] | None = None,
) -> tuple[tuple[str, ...], str]:
    """TRIAGE_RECALL_TIERS and TRIAGE_RECALL_ORDER through the job's parsers; invalid stops the run."""
    env = dict(os.environ) if env is None else env
    try:
        return parse_tiers(env.get(RECALL_TIERS_ENV)), parse_order(
            env.get(RECALL_ORDER_ENV)
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from None


@dataclass(frozen=True)
class PreparedArm:
    target: Target
    model: str
    metadata: dict[str, Any]


def prepare_arm(
    arm: str,
    eval_set: EvalSet,
    approvals: Iterable[ApprovalKey] = (),
    approvals_file: str = "none",
) -> PreparedArm:
    """The arm with the job's settings (provider, model, prices, recall) and the metadata that names them."""
    tiers, order = recall_settings()
    approvals = list(approvals)
    assessor = None
    if arm != RULES:
        assessor = (
            build_assessor()
            if eval_set.profile is BANK
            else build_assessor(profile=eval_set.profile)
        )
    target = make_target(
        arm,
        assessor,
        price_in=_float_env("TRIAGE_PRICE_IN_PER_MTOK"),
        price_out=_float_env("TRIAGE_PRICE_OUT_PER_MTOK"),
        tiers=tiers,
        order=order,
        approvals=approvals,
        profile=eval_set.profile,
    )
    return PreparedArm(
        target,
        assessor.model if assessor is not None else RULES,
        {
            "recall_tiers": ",".join(tiers),
            "recall_order": order,
            "approvals_file": approvals_file,
            "approvals_count": len(approvals),
        },
    )


def main(
    argv: list[str] | None = None,
    out: TextIO = sys.stdout,
    err: TextIO = sys.stderr,
    client: Any = None,
) -> None:
    parser = argparse.ArgumentParser(prog="python -m cve_triage.evals.run")
    parser.add_argument("--arm", required=True, choices=ARMS)
    parser.add_argument("--dataset", help="default: the dataset of the set")
    parser.add_argument("--dataset-tag", default="latest")
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--max-concurrency", type=int, default=2)
    parser.add_argument("--git-commit", default=UNKNOWN_COMMIT)
    parser.add_argument(
        "--approvals",
        type=Path,
        default=None,
        help="eval approvals file (e.g. evals/data/approvals.yaml); matching rows become approved",
    )
    add_set_option(parser)
    args = parser.parse_args(argv)
    eval_set = SETS[args.eval_set]
    if eval_set.profile is OT:
        if args.approvals:
            raise SystemExit(f"--approvals is not available with --set {eval_set.name}")
        # stop here, before any LangSmith or model call, when the set is not frozen yet
        load_frozen(eval_set.frozen_file, eval_set.freeze_command)

    approvals = load_approvals(args.approvals) if args.approvals else []
    unmatched = unmatched_approvals(approvals, load_frozen()) if approvals else []
    if unmatched:
        print(
            f"warning: {len(unmatched)} of {len(approvals)} approvals in {args.approvals.name} "
            "match no frozen recalled row",
            file=err,
        )
    prepared = prepare_arm(
        args.arm,
        eval_set,
        approvals,
        args.approvals.name if args.approvals else "none",
    )

    if client is None:
        from langsmith import Client

        client = Client()
    scores = run_experiment(
        args.arm,
        prepared.target,
        client=client,
        dataset=args.dataset or eval_set.dataset,
        dataset_tag=args.dataset_tag,
        model=prepared.model,
        git_commit=args.git_commit,
        repetitions=args.repetitions,
        max_concurrency=args.max_concurrency,
        extra_metadata=prepared.metadata,
        profile=eval_set.profile,
    )
    print(format_summary(args.arm, prepared.model, scores), file=out)


if __name__ == "__main__":
    main()
