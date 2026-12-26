"""The answer to one document and where it comes from.

A reader gets a document and returns an `Outcome`. The only reader so far looks up stored answers; the real
model comes with version 0.1."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, ValidationError

from intake.documents import Document
from intake.text import storable

HAND_WRITTEN = "by_hand"  # the source of an answer, not the next step
NO_STORED_ANSWER = "no stored answer, use the real model for new documents"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class FieldAnswer(_Strict):
    value: str
    quote: str | None = None


class Answer(_Strict):
    doc_type: str
    summary: str
    fields: dict[str, FieldAnswer | None] = {}

    def filled(self) -> dict[str, FieldAnswer]:
        return {name: f for name, f in self.fields.items() if f is not None}


@dataclass(frozen=True)
class Outcome:
    raw: Any  # as it came, also if it is unusable
    source: str | None  # HAND_WRITTEN or the name of a model; None without an answer
    problem: str | None = None  # why there is no answer
    input_tokens: int | None = None
    output_tokens: int | None = None

    @property
    def answer(self) -> Answer | None:
        """None if the answer does not have the agreed form."""
        try:
            return Answer.model_validate(self.raw)
        except ValidationError:
            return None


class Reader(Protocol):
    def read(self, document: Document) -> Outcome: ...


def source_text(source: str | None) -> str:
    if source is None:
        return "no answer"
    if source == HAND_WRITTEN:
        return "answer written by hand, not by a model"
    return f"answer of the model {source}"


class StoredAnswers:
    """Answers from `answers.jsonl`, one line per document, found by the SHA-256 of the document."""

    def __init__(self, path: Path):
        self._rows: dict[str, dict[str, Any]] = {}
        for line in path.read_text("utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                self._rows[row["document"]] = row

    def read(self, document: Document) -> Outcome:
        row = self._rows.get(document.sha256)
        if row is None:
            return Outcome(None, None, problem=NO_STORED_ANSWER)
        return Outcome(
            storable(row["answer"]),
            row["source"],
            input_tokens=row["input_tokens"],
            output_tokens=row["output_tokens"],
        )
