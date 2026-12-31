"""From a checked answer to facts, and from facts to one next step. A document can't choose its step: the
answer only supplies checked fields, and the first group of rules with a hit decides."""

from __future__ import annotations

from datetime import datetime

from intake import guard
from intake.answer import Answer
from intake.documents import Document
from intake.pack import BY_HAND, Case, Hit, Pack, Result, Value
from intake.text import passage_in

NO_ANSWER_RULE = "B1"


def collect(pack: Pack, document: Document, answer: Answer, clock: datetime) -> Case:
    """The fields that the guard let through, plus what the pack knows about them. The passages are shown as they stand
    in the document. A field that always needs an answer and has none stays missing."""

    def shown(quote: str | None) -> str | None:
        return quote and (passage_in(quote, document.text) or quote)

    filled = answer.filled()
    fields = {}
    for f in pack.fields_of(answer.doc_type):
        if given := filled.get(f.name):
            fields[f.name] = Value(
                given.value, shown(given.quote), shown(given.date_quote)
            )
        elif f.unquoted_choice is not None and not f.always:
            fields[f.name] = Value(f.unquoted_choice, None)
    return Case(
        document_name=document.name,
        sha256=document.sha256,
        text=document.text,
        doc_type=answer.doc_type,
        fields=fields,
        entries=pack.look_up(document.text, fields),
        clock=clock,
    )


def without_answer(verdict: guard.Verdict) -> Result:
    """No usable answer: a person takes the document over, whatever the pack says."""
    if verdict.result == guard.NO_ANSWER:
        return Result(
            BY_HAND,
            tuple(Hit(NO_ANSWER_RULE, f"By hand: {r}") for r in verdict.reasons),
        )
    return Result(
        BY_HAND,
        tuple(
            Hit(NO_ANSWER_RULE, f"The guard rejected the answer: {r}")
            for r in verdict.reasons
        ),
    )


def choose(pack: Pack, case: Case) -> Result:
    """The step of the first group with a hit, and every hit in that group."""
    for i, group in enumerate(pack.groups):
        hits = _hits(pack, i, case)
        if not hits:
            continue
        later = range(i + 1, len(pack.groups)) if group.step != BY_HAND else range(0)
        points = [
            hit
            for j in later
            if pack.groups[j].open_points
            for hit in _hits(pack, j, case)
        ]
        return Result(group.step, tuple(hits), tuple(points))
    return Result(BY_HAND, (Hit(NO_ANSWER_RULE, "By hand: no rule applies"),))


def _hits(pack: Pack, index: int, case: Case) -> list[Hit]:
    return [Hit(r.id, text) for r in pack.groups[index].rules for text in r.check(case)]
