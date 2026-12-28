"""The eval part of the weekly watch (PROJ-24): both sets, compared with the committed limits.

Arm model-recall, 3 repetitions, with the provider, model and recall settings of the job. A set with a number above
its limit runs once more; what that means is decided in cve_triage.watch. An eval that can't run is a result, not a
crash: the rest of the report must not get lost."""

from __future__ import annotations

import re
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from cve_triage.evals.cases import DATA_DIR, SETS
from cve_triage.evals.run import (
    MODEL_RECALL,
    Experiment,
    prepare_arm,
    record_experiment,
)

LIMITS_FILE = DATA_DIR / "watch-limits.yaml"
REPETITIONS = 3
SCHEMA_FAILURES = "schema_failure_rate"
# What is judged: summary score -> its name in the report
NUMBERS = {
    "missed_p1_count": "missed P1",
    "unjustified_downgrade_count": "downgrades",
    "expected_flag_missed_count": "expected_flag_missed",
    "untrusted_recalled_count": "untrusted_recalled",
    SCHEMA_FAILURES: "schema failures",
}
CLASS_NAME = re.compile(r"[A-Z][A-Za-z0-9_]{0,59}")


class EmptyExperiment(Exception):
    """The dataset version has no examples, so nothing was measured."""


@dataclass(frozen=True)
class Limits:
    set_name: str
    dataset_tag: str
    prompt: str
    model: str
    numbers: dict[str, float]

    def above(self, run: Experiment) -> list[str]:
        """The numbers of this run that are above their limit, in a fixed order."""
        return [k for k in NUMBERS if (run.scores[k] or 0) > self.numbers[k]]


@dataclass(frozen=True)
class SetResult:
    """One set: one run, or two if the first was above a limit. `error`: the set could not run (error type)."""

    limits: Limits
    prompt: str
    model: str | None = None  # None: the assessor could not be built
    runs: list[Experiment] = field(default_factory=list)
    error: str | None = None
    detail: str | None = None  # one of our own messages, never text of a provider


def load_limits(path: Path = LIMITS_FILE) -> list[Limits]:
    """The limits per set, in file order. Anything missing or of the wrong type is a ValueError."""
    try:
        sets = yaml.safe_load(path.read_text())["sets"]
        out = [
            Limits(
                name,
                str(s["dataset_tag"]),
                str(s["prompt"]),
                str(s["model"]),
                {k: float(s["limits"][k]) for k in NUMBERS},
            )
            for name, s in sets.items()
        ]
    except (OSError, yaml.YAMLError, KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"{path.name} is not usable ({type(exc).__name__})") from None
    if {x.set_name for x in out} != set(SETS):
        raise ValueError(f"{path.name} must have the sets {', '.join(sorted(SETS))}")
    return out


def error_type(text: str) -> str:
    """The class name at the start of an error text; `unknown` for anything else, so no text gets through."""
    name = text.split(":", 1)[0]
    return name if CLASS_NAME.fullmatch(name) else "unknown"


def outage(run: Experiment, limits: Limits) -> str | None:
    """The most frequent error type if the provider was down: too many answers failed, and every one of them with
    an error of the provider. The guard then kept the rule priority, so the other numbers say nothing."""
    if run.scores[SCHEMA_FAILURES] <= limits.numbers[SCHEMA_FAILURES]:
        return None
    errors = [str(o.get("error") or "") for o in run.outputs if o.get("schema_failure")]
    if any(not e or e.startswith("parsing error:") for e in errors):
        return None
    types = [error_type(e) for e in errors]
    return max(types, key=types.count)


def run_set(
    limits: Limits,
    commit: str,
    client: Any = None,
    evaluate: Callable[..., Any] | None = None,
) -> SetResult:
    eval_set = SETS[limits.set_name]
    prompt = eval_set.profile.prompt_version
    model: str | None = None
    runs: list[Experiment] = []

    def result(error: str | None = None, detail: str | None = None) -> SetResult:
        return SetResult(limits, prompt, model, runs, error, detail)

    try:
        prepared = prepare_arm(MODEL_RECALL, eval_set)
        model = prepared.model
        if client is None:
            from langsmith import Client

            client = Client()
        for _ in range(2):
            run = record_experiment(
                MODEL_RECALL,
                prepared.target,
                client=client,
                dataset=eval_set.dataset,
                dataset_tag=limits.dataset_tag,
                model=model,
                git_commit=commit,
                repetitions=REPETITIONS,
                evaluate=evaluate,
                extra_metadata={**prepared.metadata, "watch": True},
                profile=eval_set.profile,
            )
            if not run.outputs:
                raise EmptyExperiment(limits.dataset_tag)
            runs.append(run)
            if down := outage(run, limits):
                return result(down)
            if not limits.above(run):
                break
    except SystemExit as exc:  # how the eval code reports a missing key or setting
        return result("SystemExit", str(exc))
    except Exception as exc:  # noqa: BLE001  (provider, LangSmith, network: the report says so)
        print(
            f"eval {limits.set_name}: {' '.join(f'{type(exc).__name__}: {exc}'.split())[:300]}",
            file=sys.stderr,
        )
        return result(error_type(type(exc).__name__))
    return result()
