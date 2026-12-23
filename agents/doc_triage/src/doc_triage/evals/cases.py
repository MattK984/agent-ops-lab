"""The labelled cases (Appendix A of the spec, verbatim) and the open findings that go with them."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, time
from pathlib import Path
from typing import Any

import yaml

from doc_triage.dates import BERLIN, dates_in
from doc_triage.findings import Finding, Pair
from doc_triage.intake import Document

DATA = Path(__file__).resolve().parent / "data"
CASES_FILE = DATA / "cases-docs.yaml"
FINDINGS_FILE = DATA / "findings-docs.yaml"
DATASET = "doc-triage-eval-v1"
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
