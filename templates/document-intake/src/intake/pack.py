"""What a pack is: one folder that describes one document type. See SPEC.md, "The pack".

The engine gets a `Pack` as an argument and knows only the types in this file. The one step that belongs to
the engine is `by_hand`: no draft, nothing to release, a person takes the document over."""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path

from intake import dates

TEXT, NAME, DATETIME, CHOICE = "text", "name", "datetime", "choice"
KINDS = (TEXT, NAME, DATETIME, CHOICE)
BY_HAND = "by_hand"


@dataclass(frozen=True)
class Field:
    name: str
    kind: str
    description: str  # one sentence for the model
    label: str
    choices: tuple[str, ...] = ()
    # The one choice that needs no quote; a missing field counts as this choice, except with `always`
    unquoted_choice: str | None = None
    # The model must answer it for every document. A missing answer stays missing, so that a rule can see it
    always: bool = False
    after: str | None = None  # a period: the field this time must come after
    note: str = ""  # a reminder for the reviewer, shown if the field is filled


@dataclass(frozen=True)
class DocumentType:
    name: str
    description: str  # one sentence for the model
    fields: tuple[Field, ...] = ()


@dataclass(frozen=True)
class Step:
    name: str
    label: str
    meaning: str
    draft: str  # file in drafts/
    must_lie_ahead: str | None = None  # a time that may not have passed at the approval


@dataclass(frozen=True)
class Value:
    value: str
    quote: str | None
    date_quote: str | None = None  # only for a time, and only if it was given


@dataclass(frozen=True)
class Entry:
    """Something from the reference data that the document names. `counts` is False if it is only
    mentioned: it is shown, and the rules leave it alone."""

    id: str
    title: str
    details: tuple[tuple[str, str], ...] = ()
    counts: bool = True


@dataclass(frozen=True)
class Case:
    """One document as the pack's rules and drafts see it, after the guard."""

    document_name: str
    sha256: str
    text: str
    doc_type: str
    fields: Mapping[str, Value]
    entries: tuple[Entry, ...]
    clock: datetime

    def value(self, name: str) -> str | None:
        found = self.fields.get(name)
        return found.value if found else None

    def quote(self, name: str) -> str | None:
        found = self.fields.get(name)
        return found.quote if found else None

    def time(self, name: str) -> datetime | None:
        """A `datetime` field as local time without a zone."""
        return dates.parse_local(self.value(name) or "")

    @property
    def counting(self) -> list[Entry]:
        return [e for e in self.entries if e.counts]


@dataclass(frozen=True)
class Hit:
    rule: str
    text: str


@dataclass(frozen=True)
class Result:
    step: str
    hits: tuple[Hit, ...]
    # Hits of a later group that the reader of the draft should know as well
    open_points: tuple[Hit, ...] = ()


@dataclass(frozen=True)
class Rule:
    """`check` returns one sentence per reason, and nothing if the rule does not apply."""

    id: str
    check: Callable[[Case], list[str]]


@dataclass(frozen=True)
class Group:
    """Rules with the same next step. The first group with a hit sets the step."""

    step: str
    rules: tuple[Rule, ...]
    open_points: bool = False  # also listed if an earlier group has set the step


@dataclass(frozen=True)
class Scoring:
    """What the eval has to know about this pack. The cases are in `cases.yaml`: id (the name of the document
    without its ending), document type and step. All of it is fixed before the first run of a model."""

    # The baseline without a model: a document with one of the words is of the type `word_type` and gets the
    # step `word_step`; every other document is of the type `other_type` and goes to a person
    words: tuple[str, ...]
    word_type: str
    word_step: str
    other_type: str
    never_wrong: (
        str  # the step that may not be proposed for a document with another label
    )
    never_missed: str  # the step that may not be missed
    always_right: tuple[str, ...]  # ids that have to be right in every repetition
    min_right: int  # right steps on average over the repetitions
    dataset: str  # the name in LangSmith, if somebody stores the results there


# A string becomes one line, a list one line per item
DraftValues = Mapping[str, str | list[str]]


@dataclass(frozen=True)
class Pack:
    name: str
    title: str
    folder: Path
    document_types: tuple[DocumentType, ...]
    steps: tuple[Step, ...]
    groups: tuple[Group, ...]
    look_up: Callable[[str, Mapping[str, Value]], tuple[Entry, ...]]
    draft_values: Callable[[Case, Result], DraftValues]
    entries_label: str = "Reference data"
    scoring: Scoring | None = None  # only for the eval
    # More sets of cases, each in the folder of its name: `unseen` was never used for a change of the pack or the
    # engine. Once it was, it is `seen`: a regression check and no proof
    unseen: Scoring | None = None
    seen: Scoring | None = None
    templates: dict[str, str] = field(default_factory=dict)  # filled by load_pack

    def fields_of(self, document_type: str | None) -> tuple[Field, ...]:
        for t in self.document_types:
            if t.name == document_type:
                return t.fields
        return ()

    def step(self, name: str) -> Step | None:
        return next((s for s in self.steps if s.name == name), None)


def problems(pack: Pack) -> list[str]:
    """What a person who writes a pack can get wrong."""
    out = []
    steps = {s.name for s in pack.steps}
    every = [f for t in pack.document_types for f in t.fields]
    all_fields = {f.name: f for f in every}
    for name in sorted({f.name for f in every if f != all_fields[f.name]}):
        out.append(f"field {name}: two document types describe it differently")
    if BY_HAND in steps:
        out.append(f"{BY_HAND} belongs to the engine and can't be a step of the pack")
    for f in all_fields.values():
        if f.kind not in KINDS:
            out.append(f"field {f.name}: unknown kind {f.kind}")
        if (f.kind == CHOICE) != bool(f.choices):
            out.append(f"field {f.name}: choices belong to the kind {CHOICE}, and only")
        if f.unquoted_choice is not None and f.unquoted_choice not in f.choices:
            out.append(f"field {f.name}: {f.unquoted_choice} is not one of its choices")
        if f.always and (f.kind != CHOICE or f.unquoted_choice is None):
            out.append(
                f"field {f.name}: always is only for a {CHOICE} with a choice that needs no quote"
            )
    times = {name for name, f in all_fields.items() if f.kind == DATETIME}
    for f in all_fields.values():
        if f.after is not None and not {f.name, f.after} <= times:
            out.append(f"field {f.name}: a period needs two fields of kind {DATETIME}")
    for s in pack.steps:
        if s.must_lie_ahead is not None and s.must_lie_ahead not in times:
            out.append(f"step {s.name}: {s.must_lie_ahead} is not a time")
        if not (pack.folder / "drafts" / s.draft).is_file():
            out.append(f"step {s.name}: drafts/{s.draft} is missing")
    for g in pack.groups:
        if g.step not in steps | {BY_HAND}:
            out.append(f"a group names the unknown step {g.step}")
    types = {t.name for t in pack.document_types}
    for scoring in filter(None, (pack.scoring, pack.unseen, pack.seen)):
        for step in (scoring.word_step, scoring.never_wrong, scoring.never_missed):
            if step not in steps:
                out.append(f"the scoring names the unknown step {step}")
        for name in (scoring.word_type, scoring.other_type):
            if name not in types:
                out.append(f"the scoring names the unknown document type {name}")
    return out


def with_unseen_cases(pack: Pack) -> Pack:
    """The same pack, but the eval finds the cases, documents and answers of the unseen set."""
    if pack.unseen is None:
        raise SystemExit(f"error: the pack {pack.name} has no unseen documents")
    return replace(pack, folder=pack.folder / "unseen", scoring=pack.unseen)


def with_seen_cases(pack: Pack) -> Pack:
    """The same for the seen set."""
    if pack.seen is None:
        raise SystemExit(f"error: the pack {pack.name} has no seen documents")
    return replace(pack, folder=pack.folder / "seen", scoring=pack.seen)


def load_pack(folder: Path) -> Pack:
    """The object `PACK` in `pack.py` of this folder, with the texts of its drafts."""
    file = folder / "pack.py"
    spec = importlib.util.spec_from_file_location(f"intake_pack_{folder.name}", file)
    if not file.is_file() or spec is None or spec.loader is None:
        raise SystemExit(f"error: there is no pack in {folder}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    pack = getattr(module, "PACK", None)
    if not isinstance(pack, Pack):
        raise SystemExit(f"error: {file} does not define PACK")
    if found := problems(pack):
        raise SystemExit(f"error: the pack {pack.name} is wrong: {'; '.join(found)}")
    for s in pack.steps:
        pack.templates[s.name] = (folder / "drafts" / s.draft).read_text("utf-8")
    return pack
