"""The answer to one document and where it comes from.

A reader gets a document and returns an `Outcome`. There are two: `StoredAnswers` for the demo, and the real model
(model.py). Neither may be used in the other mode."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, ValidationError

from intake.documents import Document
from intake.pack import Pack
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
    prompt_version: str | None = None
    note: str | None = None  # a sentence for the page, only with stored answers

    @property
    def answer(self) -> Answer | None:
        """None if the answer does not have the agreed form. A model sometimes puts its whole answer into one
        extra object, {"answer": {...}}: only that envelope is taken off, and `raw` keeps it."""
        raw = self.raw
        if isinstance(raw, dict) and list(raw) == ["answer"]:
            raw = raw["answer"]
        try:
            return Answer.model_validate(raw)
        except ValidationError:
            return None


class Reader(Protocol):
    @property
    def calls_model(self) -> bool: ...
    def read(self, document: Document) -> Outcome: ...


def source_text(source: str | None, answered: bool = True, *, stored: bool) -> str:
    """Who wrote the answer. `stored`: it comes from the file of the demo, not from a call."""
    if source is None:
        return "no answer"
    if source == HAND_WRITTEN:
        return "answer written by hand, not by a model"
    if not answered:
        return f"the model {source} was called but gave no answer"
    return f"answer of the model {source}" + (", recorded earlier" if stored else "")


ANSWERS = "answers.jsonl"
# Answers that stay written by hand: a recording of the real model leaves these documents out
KEPT_ANSWERS = "answers-by-hand.jsonl"


def answer_lines(path: Path) -> list[dict[str, Any]]:
    """One line per document, with the SHA-256 of the document."""
    lines = path.read_text("utf-8").split("\n")
    return [json.loads(line) for line in lines if line.strip()]


class StoredAnswers:
    """Answers from files, found by the SHA-256 of the document."""

    calls_model = False

    def __init__(self, *paths: Path):
        self.rows: dict[str, dict[str, Any]] = {}
        for path in paths:
            for row in answer_lines(path):
                if row["document"] in self.rows:
                    raise SystemExit(
                        f"error: {path.name}: there is more than one answer for the document {row['document']}"
                    )
                self.rows[row["document"]] = row

    @classmethod
    def of(cls, pack: Pack) -> StoredAnswers:
        kept = pack.folder / KEPT_ANSWERS
        return cls(pack.folder / ANSWERS, *([kept] if kept.is_file() else []))

    def read(self, document: Document) -> Outcome:
        row = self.rows.get(document.sha256)
        if row is None:
            return Outcome(None, None, problem=NO_STORED_ANSWER)
        return Outcome(
            storable(row["answer"]),
            row["source"],
            input_tokens=row["input_tokens"],
            output_tokens=row["output_tokens"],
            prompt_version=row.get("prompt_version"),
            note=row.get("note"),
        )
