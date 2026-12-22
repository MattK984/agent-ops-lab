"""Eval cases (analyst labels) and frozen cases (model inputs), plus the candidate rebuilt from them."""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from cve_triage.assess import BANK, LLM, OT, Candidate, Profile, build_prompt

DATA_DIR = Path(__file__).resolve().parent / "data"
CASES_FILE = DATA_DIR / "cases.yaml"
FROZEN_FILE = DATA_DIR / "frozen.jsonl"
FREEZE_COMMAND = "python -m cve_triage.evals.freeze"
UNKNOWN_COMMIT = "unknown"


@dataclass(frozen=True)
class EvalSet:
    """One labelled set: its files, dataset name and assessment profile (PROJ-11)."""

    name: str
    cases_file: Path
    frozen_file: Path
    dataset: str
    profile: Profile
    freeze_command: str


SETS = {
    "bank": EvalSet(
        "bank", CASES_FILE, FROZEN_FILE, "cve-triage-eval-v1", BANK, FREEZE_COMMAND
    ),
    "plant": EvalSet(
        "plant",
        DATA_DIR / "cases-plant.yaml",
        DATA_DIR / "frozen-plant.jsonl",
        "cve-triage-plant-eval-v1",
        OT,
        f"{FREEZE_COMMAND} --set plant",
    ),
}
DEFAULT_SET = "bank"


def add_set_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--set",
        dest="eval_set",
        choices=sorted(SETS),
        default=DEFAULT_SET,
        help="eval set: cases, frozen file, dataset and profile (default: bank)",
    )


@dataclass(frozen=True)
class EvalCase:
    case_id: str
    cve_id: str
    host_id: str
    label: str
    label_reason: str
    tags: tuple[str, ...] = ()


def load_cases(path: Path = CASES_FILE) -> tuple[str, list[EvalCase]]:
    """Dataset name and the labelled cases, in file order."""
    doc = yaml.safe_load(path.read_text())
    cases = [
        EvalCase(
            c["case_id"],
            c["cve_id"],
            c["host_id"],
            c["label"],
            c["label_reason"],
            tuple(c.get("tags") or ()),
        )
        for c in doc["cases"]
    ]
    return doc["dataset"], cases


def load_frozen(
    path: Path = FROZEN_FILE, freeze_command: str = FREEZE_COMMAND
) -> list[dict[str, Any]]:
    if not path.exists():
        raise SystemExit(
            f"{path} not found. Create it first with `{freeze_command}` "
            "(see docs/cve-triage/evals.md)."
        )
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def prompt_facts(c: Candidate) -> dict[str, Any]:
    """The facts object the production prompt builder sends as the human message."""
    return json.loads(build_prompt(c)[1][1])


@dataclass
class FrozenCandidate(Candidate):
    """A Candidate rebuilt from frozen facts. The frozen `affected_software` holds product strings,
    not CPEs, so `products` returns them unchanged and build_prompt gives the same facts again."""

    frozen_products: list[str] = field(default_factory=list)

    @property
    def products(self) -> list[str]:
        return list(self.frozen_products)


def rebuild_candidate(inputs: dict[str, Any]) -> FrozenCandidate:
    """Lines frozen under assess-v2 hold the feed text in `cve`; later ones under
    `untrusted_feed_text`. Both rebuild the same candidate (the prompt builder decides the shape)."""
    return FrozenCandidate(
        cve_id=inputs["cve_id"],
        host_id=inputs["host_id"],
        cpes=[],
        cve={**inputs["cve"], **(inputs.get("untrusted_feed_text") or {})},
        host=dict(inputs["host"]),
        rule_priority=inputs["rule_priority"],
        rule_reason=inputs["rule_reason"],
        fingerprint={},
        route=LLM,
        recalled=[dict(r) for r in inputs["recalled_analyses"]],
        frozen_products=list(inputs["affected_software"]),
    )
