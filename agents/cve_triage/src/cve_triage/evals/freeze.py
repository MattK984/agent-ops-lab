"""Freeze the labelled eval cases into model inputs (read-only against the live database).

For each case: raw CVE record from the CVE cache -> normalize -> match against the inventory ->
production selection with the route forced to `llm` (no CVSS threshold, no cap, no "unchanged"
skip) -> recall of the top `recall_k` analyses, excluding every analysis of the case's own pair.
The facts are read back from the production prompt builder, plus the host's compensating controls
(`controls`, for the guard only).

Recall reads every trust tier (the model-recall arm applies the production tier filter later, so the
frozen recall shows what the filter removes); guard-rejected and unapproved flagged rows never come
back. Cases tagged `synthetic` are hand-written: their lines are copied unchanged from the current
frozen file (FROZEN_FILE), never frozen again.

All cases are checked before anything is printed: on any error stdout stays empty and the exit
code is 1. JSONL goes to stdout, progress and errors to stderr.

    python -m cve_triage.evals.freeze --git-commit "$(git rev-parse HEAD)" > /tmp/frozen.jsonl

`--set plant` (PROJ-11) freezes the plant cases; the loaded inventory's sector must fit the set.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from cve_triage.assess import LLM, profile_for, select_candidates
from cve_triage.db import Store
from cve_triage.evals.cases import (
    FROZEN_FILE,
    SETS,
    UNKNOWN_COMMIT,
    EvalCase,
    EvalSet,
    add_set_option,
    load_cases,
    load_frozen,
    prompt_facts,
)
from cve_triage.matcher import AFFECTED, Inventory, match_cve
from cve_triage.memory import Embedder, case_text
from cve_triage.normalize import normalize
from cve_triage.trust import TIERS

SYNTHETIC = "synthetic"


class FreezeError(Exception):
    """One or more cases cannot be frozen; one line per case."""

    def __init__(self, problems: list[str]):
        super().__init__("\n".join(problems))
        self.problems = problems


def freeze_case(
    case: EvalCase,
    store: Store,
    inventory: Inventory,
    embedder: Embedder,
    recall_k: int,
    *,
    frozen_at: str,
    source_commit: str,
) -> dict[str, Any]:
    raw = store.cve_record(case.cve_id)
    if raw is None:
        raise ValueError(f"{case.case_id}: {case.cve_id} is not in the CVE cache")
    cve = normalize(raw)
    matches = [m for m in match_cve(cve, inventory) if m.host_id == case.host_id]
    if not any(m.result == AFFECTED for m in matches):
        results = sorted({m.result for m in matches}) or ["no match"]
        raise ValueError(
            f"{case.case_id}: the matcher no longer says affected for "
            f"{case.cve_id} on {case.host_id} ({', '.join(results)})"
        )
    candidates, _ = select_candidates(
        matches, {cve.cve_id: cve}, inventory, {}, min_cvss=0.0, cap=1
    )
    (c,) = candidates  # one affected pair in, one candidate out
    c.route = LLM
    (vector,) = embedder([case_text(c)])
    c.recalled = store.recall(vector, recall_k, -1, exclude_pair=c.key, tiers=TIERS)
    inputs = prompt_facts(c)
    inputs["controls"] = list(c.host.get("compensating_controls") or [])
    return {
        "case_id": case.case_id,
        "inputs": inputs,
        "outputs": {"label": case.label, "label_reason": case.label_reason},
        "metadata": {
            "tags": list(case.tags),
            "frozen_at": frozen_at,
            "prompt_version": profile_for(inventory.sector).prompt_version,
            "source_commit": source_commit,
        },
    }


def freeze_cases(
    cases: list[EvalCase],
    store: Store,
    inventory: Inventory,
    embedder: Embedder,
    recall_k: int = 3,
    *,
    source_commit: str = UNKNOWN_COMMIT,
    now: datetime | None = None,
    log: TextIO = sys.stderr,
    keep: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Frozen lines in case order, or FreezeError listing every case that failed.

    `keep`: current frozen lines by case_id; a case tagged `synthetic` takes its line from there
    unchanged (it is hand-written and cannot be frozen from the database)."""
    frozen_at = (now or datetime.now(UTC)).replace(microsecond=0).isoformat()
    lines, problems = [], []
    for case in cases:
        if SYNTHETIC in case.tags:
            kept = (keep or {}).get(case.case_id)
            if kept is None:
                problems.append(
                    f"{case.case_id}: synthetic case has no hand-written line in the frozen file"
                )
            else:
                lines.append(kept)
                print(f"kept {case.case_id} (synthetic, hand-written)", file=log)
            continue
        try:
            lines.append(
                freeze_case(
                    case,
                    store,
                    inventory,
                    embedder,
                    recall_k,
                    frozen_at=frozen_at,
                    source_commit=source_commit,
                )
            )
            print(f"frozen {case.case_id} ({case.cve_id} on {case.host_id})", file=log)
        except ValueError as exc:
            problems.append(str(exc))
    if problems:
        raise FreezeError(problems)
    return lines


def write_jsonl(lines: list[dict[str, Any]], out: TextIO) -> None:
    out.writelines(json.dumps(line, ensure_ascii=False) + "\n" for line in lines)


def freeze_to(
    out: TextIO,
    cases: list[EvalCase],
    store: Store,
    inventory: Inventory,
    embedder: Embedder,
    recall_k: int = 3,
    *,
    source_commit: str = UNKNOWN_COMMIT,
    now: datetime | None = None,
    keep: dict[str, dict[str, Any]] | None = None,
) -> int:
    """Freeze every case, then write the JSONL. On any failure: errors on stderr, nothing on `out`,
    SystemExit (code 1)."""
    try:
        lines = freeze_cases(
            cases,
            store,
            inventory,
            embedder,
            recall_k,
            source_commit=source_commit,
            now=now,
            keep=keep,
        )
    except FreezeError as exc:
        for problem in exc.problems:
            print(f"error: {problem}", file=sys.stderr)
        raise SystemExit(
            f"freeze failed: {len(exc.problems)} case(s), nothing written"
        ) from None
    write_jsonl(lines, out)
    print(f"froze {len(lines)} cases (recall_k={recall_k})", file=sys.stderr)
    return len(lines)


def current_lines(path: Path = FROZEN_FILE) -> dict[str, dict[str, Any]]:
    """The committed frozen lines by case_id (empty if there is no frozen file yet)."""
    if not path.exists():
        return {}
    return {line["case_id"]: line for line in load_frozen(path)}


def check_sector(eval_set: EvalSet, inventory: Inventory) -> None:
    """Stop when the inventory belongs to another estate than the set: its host facts would be
    frozen under the wrong profile."""
    if profile_for(inventory.sector) is eval_set.profile:
        return
    raise SystemExit(
        f"--set {eval_set.name} does not fit the inventory {inventory.path} "
        f"(sector: {inventory.sector or 'none'}); set CVE_INVENTORY and CVE_DB to the "
        f"{eval_set.name} estate"
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m cve_triage.evals.freeze")
    parser.add_argument(
        "--git-commit",
        default=UNKNOWN_COMMIT,
        help="commit the image was built from (recorded as source_commit)",
    )
    add_set_option(parser)
    args = parser.parse_args(argv)
    eval_set = SETS[args.eval_set]

    from cve_triage.db import (
        PostgresStore,
        require_agent_credentials,
        require_least_privilege,
    )
    from cve_triage.memory import FastEmbedder
    from cve_triage.triage import DEFAULT_INVENTORY

    require_agent_credentials()
    _, cases = load_cases(eval_set.cases_file)
    inventory = Inventory.load(os.getenv("CVE_INVENTORY") or DEFAULT_INVENTORY)
    check_sector(eval_set, inventory)
    store = PostgresStore()
    try:
        require_least_privilege(store.conn)
        freeze_to(
            sys.stdout,
            cases,
            store,
            inventory,
            FastEmbedder(),
            int(os.getenv("TRIAGE_RECALL_K") or 3),
            source_commit=args.git_commit,
            keep=current_lines(eval_set.frozen_file),
        )
    finally:
        store.close()


if __name__ == "__main__":
    main()
