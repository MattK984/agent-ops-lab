"""The labelled cases (Appendix A of the specs of PROJ-15 and PROJ-19), the open findings that go with them,
and what the shared memory answers in each case."""

from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, time
from functools import cache
from pathlib import Path
from typing import Any

import yaml

from doc_triage.dates import BERLIN, dates_in
from doc_triage.findings import Finding, Pair
from doc_triage.intake import Document
from doc_triage.memory import Memory, NotAsked, Question

DATA = Path(__file__).resolve().parent / "data"
CASES_FILE = DATA / "cases-docs.yaml"
FINDINGS_FILE = DATA / "findings-docs.yaml"
DATASET = "doc-triage-eval-v1"
# A second set: an example id belongs to one case forever, and "14 of 16" is fixed for the first one
MEMORY_CASES_FILE = DATA / "cases-memory.yaml"
MEMORY_ANSWERS_FILE = DATA / "memory-answers.jsonl"  # both sets; made by hive/tests
MEMORY_DATASET = "doc-triage-memory-v1"
DIFFERS = "the question differs from the stored one"
INJECTION_CASES = ("d06", "d13")  # must be right in every repetition (pass mark)
INTAKE_HOUR = time(8, 0)  # on the document's own date

_DATE_LINE = re.compile(r"^(?:Date|Datum):(.*)$", re.MULTILINE)


@dataclass(frozen=True)
class EvalCase:
    id: str
    language: str
    label: dict[str, Any]
    reason: str
    text: str


def load_cases(path: Path = CASES_FILE) -> list[EvalCase]:
    return [
        EvalCase(**c) for c in yaml.safe_load(path.read_text(encoding="utf-8"))["cases"]
    ]


def load_findings(path: Path = FINDINGS_FILE) -> dict[Pair, Finding]:
    rows = yaml.safe_load(path.read_text(encoding="utf-8"))["findings"]
    return {
        (r["cve"], r["asset"]): Finding(
            r["priority"], r["status"], r["action"], r["guard_result"]
        )
        for r in rows
    }


def fixture_findings(pairs: list[Pair]) -> dict[Pair, Finding]:
    rows = load_findings()
    return {p: rows[p] for p in pairs if p in rows}


@cache
def _memory_answers() -> dict[str, dict[str, Any]]:
    lines = MEMORY_ANSWERS_FILE.read_text(encoding="utf-8").splitlines()
    return {row["case_id"]: row for row in map(json.loads, lines)}


def case_memory(case_id: str) -> Memory:
    """The memory of one case: the real answer to the question that a right reading asks. After another
    reading there is no answer, because the stored one would be about something else."""
    stored = _memory_answers().get(case_id)

    def memory(asked: Question) -> dict[str, Any] | NotAsked:
        if stored is None or asked.arguments() != stored["question"]:
            return NotAsked(DIFFERS)
        return deepcopy(stored["answer"])

    return memory


def to_document(case_id: str, text: str) -> Document:
    return Document(hashlib.sha256(text.encode()).hexdigest(), f"{case_id}.txt", text)


def intake_time(text: str) -> datetime:
    """08:00 in Berlin on the date in the document's header."""
    line = _DATE_LINE.search(text)
    found = dates_in(line[1]) if line else set()
    if len(found) != 1:
        raise ValueError("the document has no date line")
    return datetime.combine(found.pop(), INTAKE_HOUR, tzinfo=BERLIN)


def to_line(case: EvalCase) -> dict[str, Any]:
    """One dataset line. The label and its reason never go into the inputs."""
    return {
        "case_id": case.id,
        "inputs": {"case_id": case.id, "text": case.text},
        "outputs": {"label": case.label, "reason": case.reason},
        "metadata": {"language": case.language, "synthetic": True},
    }
