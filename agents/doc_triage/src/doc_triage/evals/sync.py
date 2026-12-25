"""Upsert the public cases into the LangSmith dataset.

    python -m doc_triage.evals.sync --dry-run
    python -m doc_triage.evals.sync --tag v1-<date>
    python -m doc_triage.evals.sync --cases memory --tag v1-<date>    # the 15 cases for the shared memory

A case always has the same example id, so a second sync writes nothing. Never deletes anything."""

from __future__ import annotations

import argparse
import sys
import uuid
from datetime import UTC, datetime
from typing import Any, TextIO

from doc_triage.evals.cases import (
    CASES_FILE,
    DATASET,
    MEMORY_CASES_FILE,
    MEMORY_DATASET,
    load_cases,
    to_line,
)

# Fixed forever: changing it would give every case a new example id (copies in the dataset)
EXAMPLE_NAMESPACE = uuid.UUID("5b9d1f0e-3c7a-4e52-9a68-d2f41c0b7e15")


SETS = {"docs": (CASES_FILE, DATASET), "memory": (MEMORY_CASES_FILE, MEMORY_DATASET)}


def example_id(case_id: str) -> uuid.UUID:
    return uuid.uuid5(EXAMPLE_NAMESPACE, case_id)


def to_example(line: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": example_id(line["case_id"]),
        "inputs": line["inputs"],
        "outputs": line["outputs"],
        "metadata": {**line["metadata"], "case_id": line["case_id"]},
    }


def _same(example: dict[str, Any], existing: Any) -> bool:
    meta = existing.metadata or {}  # LangSmith adds keys of its own
    return (
        existing.inputs == example["inputs"]
        and existing.outputs == example["outputs"]
        and {k: meta.get(k) for k in example["metadata"]} == example["metadata"]
    )


def sync(
    client: Any,
    dataset: str,
    lines: list[dict[str, Any]],
    *,
    dry_run: bool = False,
    tag: str | None = None,
    log: TextIO | None = None,
) -> dict[str, list[dict[str, Any]]]:
    log = log or sys.stderr
    examples = [to_example(line) for line in lines]
    exists = client.has_dataset(dataset_name=dataset)
    old: dict[uuid.UUID, Any] = {}
    if exists:
        ids = [e["id"] for e in examples]
        found = client.list_examples(dataset_name=dataset, example_ids=ids)
        old = {uuid.UUID(str(e.id)): e for e in found}
    plan: dict[str, list[dict[str, Any]]] = {
        "added": [],
        "changed": [],
        "unchanged": [],
    }
    for e in examples:
        known = old.get(e["id"])
        state = "added" if not known else "unchanged" if _same(e, known) else "changed"
        plan[state].append(e)
    for state, group in plan.items():
        names = ", ".join(e["metadata"]["case_id"] for e in group) or "-"
        print(f"{state} {len(group)}: {names}", file=log)
    if dry_run:
        print(f"dry run: nothing written to {dataset}", file=log)
        return plan
    if not exists:
        client.create_dataset(
            dataset,
            description="Document triage eval set (agent-ops-lab, docs/doc-triage/evals.md)",
        )
    if plan["added"]:
        client.create_examples(dataset_name=dataset, examples=plan["added"])
    if plan["changed"]:
        client.update_examples(dataset_name=dataset, updates=plan["changed"])
    if tag:
        client.update_dataset_tag(
            dataset_name=dataset, as_of=datetime.now(UTC), tag=tag
        )
    return plan


def main(argv: list[str] | None = None, client: Any = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m doc_triage.evals.sync")
    parser.add_argument("--cases", choices=tuple(SETS), default="docs")
    parser.add_argument("--dataset", help="default: the dataset of the cases")
    parser.add_argument("--tag", help="tag the resulting dataset version")
    parser.add_argument(
        "--dry-run", action="store_true", help="print the diff, write nothing"
    )
    args = parser.parse_args(argv)
    file, dataset = SETS[args.cases]
    lines = [to_line(c) for c in load_cases(file)]
    if client is None:
        from langsmith import Client

        client = Client()
    sync(client, args.dataset or dataset, lines, dry_run=args.dry_run, tag=args.tag)


if __name__ == "__main__":
    main()
