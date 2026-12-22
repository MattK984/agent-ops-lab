"""Upsert frozen.jsonl into the LangSmith dataset (default `cve-triage-eval-v1`).

Example id = uuid5(EXAMPLE_NAMESPACE, case_id), so a case always lands on the same example and a
second sync writes nothing. Inputs, outputs and the harness's metadata keys decide added / changed /
unchanged. Never deletes the dataset or an example. The endpoint comes from LANGSMITH_ENDPOINT.

    python -m cve_triage.evals.sync --dry-run
    python -m cve_triage.evals.sync --tag v1-2026-12-12

`--set plant` syncs frozen-plant.jsonl into `cve-triage-plant-eval-v1` (PROJ-11).
"""

from __future__ import annotations

import argparse
import sys
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from cve_triage.evals.cases import SETS, add_set_option, load_frozen

# Fixed forever: changing it would give every case a new example id (copies in the dataset).
EXAMPLE_NAMESPACE = uuid.UUID("6f1c3b52-2d0e-5a8e-9c47-1e0b7a3d9f21")


def example_id(case_id: str) -> uuid.UUID:
    return uuid.uuid5(EXAMPLE_NAMESPACE, case_id)


def to_example(line: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": example_id(line["case_id"]),
        "inputs": line["inputs"],
        "outputs": line["outputs"],
        "metadata": {**line["metadata"], "case_id": line["case_id"]},
    }


@dataclass
class SyncPlan:
    added: list[dict[str, Any]] = field(default_factory=list)
    changed: list[dict[str, Any]] = field(default_factory=list)
    unchanged: list[dict[str, Any]] = field(default_factory=list)

    def describe(self) -> list[str]:
        def ids(examples: list[dict[str, Any]]) -> str:
            return ", ".join(e["metadata"]["case_id"] for e in examples) or "-"

        return [
            f"added {len(self.added)}: {ids(self.added)}",
            f"changed {len(self.changed)}: {ids(self.changed)}",
            f"unchanged {len(self.unchanged)}: {ids(self.unchanged)}",
        ]


def _same(example: dict[str, Any], existing: Any) -> bool:
    meta = existing.metadata or {}
    return (
        (existing.inputs or {}) == example["inputs"]
        and (existing.outputs or {}) == example["outputs"]
        and {k: meta.get(k) for k in example["metadata"]} == example["metadata"]
    )


def plan_sync(client: Any, dataset: str, lines: list[dict[str, Any]]) -> SyncPlan:
    """Compare frozen lines with the dataset; reads only."""
    examples = [to_example(line) for line in lines]
    existing: dict[uuid.UUID, Any] = {}
    if client.has_dataset(dataset_name=dataset):
        existing = {
            uuid.UUID(str(e.id)): e
            for e in client.list_examples(
                dataset_name=dataset, example_ids=[e["id"] for e in examples]
            )
        }
    plan = SyncPlan()
    for ex in examples:
        old = existing.get(ex["id"])
        if old is None:
            plan.added.append(ex)
        elif _same(ex, old):
            plan.unchanged.append(ex)
        else:
            plan.changed.append(ex)
    return plan


def apply_sync(
    client: Any,
    dataset: str,
    plan: SyncPlan,
    *,
    tag: str | None = None,
    now: datetime | None = None,
) -> None:
    """Create the dataset if needed, create added and update changed examples, tag the version."""
    if not client.has_dataset(dataset_name=dataset):
        client.create_dataset(
            dataset,
            description="CVE triage eval set (agent-ops-lab, docs/cve-triage/evals.md)",
        )
    if plan.added:
        client.create_examples(dataset_name=dataset, examples=plan.added)
    if plan.changed:
        client.update_examples(dataset_name=dataset, updates=plan.changed)
    if tag:
        client.update_dataset_tag(
            dataset_name=dataset, as_of=now or datetime.now(UTC), tag=tag
        )


def sync(
    client: Any,
    dataset: str,
    lines: list[dict[str, Any]],
    *,
    dry_run: bool = False,
    tag: str | None = None,
    log: TextIO = sys.stderr,
) -> SyncPlan:
    plan = plan_sync(client, dataset, lines)
    for line in plan.describe():
        print(line, file=log)
    if dry_run:
        print(f"dry run: nothing written to {dataset}", file=log)
        return plan
    apply_sync(client, dataset, plan, tag=tag)
    print(
        f"synced {dataset}: {len(plan.added)} added, {len(plan.changed)} updated"
        + (f", tagged {tag}" if tag else ""),
        file=log,
    )
    return plan


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m cve_triage.evals.sync")
    parser.add_argument("--dataset", help="default: the dataset of the set")
    parser.add_argument("--file", type=Path, help="default: the frozen file of the set")
    parser.add_argument("--tag", help="tag the resulting dataset version")
    parser.add_argument(
        "--dry-run", action="store_true", help="print the diff, write nothing"
    )
    add_set_option(parser)
    args = parser.parse_args(argv)
    eval_set = SETS[args.eval_set]
    lines = load_frozen(args.file or eval_set.frozen_file, eval_set.freeze_command)

    from langsmith import Client

    sync(
        Client(),
        args.dataset or eval_set.dataset,
        lines,
        dry_run=args.dry_run,
        tag=args.tag,
    )


if __name__ == "__main__":
    main()
