"""The labelled cases, the two arms and their scores. Nothing here calls a model or knows a word of a pack: the
pack says which step must not be proposed wrongly, which must not be missed, and which cases must always be right.

Averages are compared as sums over all repetitions, never rounded."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import yaml

from intake import guard
from intake.answer import HAND_WRITTEN, Reader
from intake.documents import Document, RefusedFile, read_file
from intake.pack import BY_HAND, Pack, Scoring
from intake.text import names_word
from intake.worker import build_graph

REPETITIONS = 3  # part of the pass mark


@dataclass(frozen=True)
class Labelled:
    id: str
    document: Document
    doc_type: str
    step: str


@dataclass(frozen=True)
class Scored:
    """What one arm made of one case."""

    case: Labelled
    repetition: int  # from 1
    doc_type: str | None  # None: no usable answer
    step: str
    reasons: tuple[str, ...]
    guard_result: str | None = None  # None: the arm without a model
    raw: Any = None
    source: str | None = None
    prompt_version: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    seconds: float | None = None
    form_errors: tuple[str, ...] = ()

    @property
    def right(self) -> bool:
        return self.step == self.case.step

    @property
    def called(self) -> bool:
        return self.source not in (None, HAND_WRITTEN)


def scoring_of(pack: Pack) -> Scoring:
    if pack.scoring is None:
        raise SystemExit(f"error: the pack {pack.name} has no scoring, so no eval")
    return pack.scoring


def load_cases(pack: Pack) -> list[Labelled]:
    path = pack.folder / "cases.yaml"
    if not path.is_file():
        raise SystemExit(f"error: the pack {pack.name} has no cases.yaml")
    out = []
    for c in yaml.safe_load(path.read_text("utf-8"))["cases"]:
        try:
            document = read_file(pack.folder / "documents" / f"{c['id']}.txt")
        except RefusedFile as exc:
            raise SystemExit(f"error: the document of case {c['id']}: {exc}") from None
        out.append(Labelled(c["id"], document, c["doc_type"], c["step"]))
    return out


def rules_arm(pack: Pack, cases: Sequence[Labelled]) -> list[Scored]:
    """The baseline: the type by a fixed word list, and one step for every document of that type."""
    s = scoring_of(pack)
    out = []
    for case in cases:
        word = next((w for w in s.words if names_word(case.document.text, w)), None)
        out.append(
            Scored(
                case,
                1,
                s.word_type if word else s.other_type,
                s.word_step if word else BY_HAND,
                (f'the word "{word}"' if word else "no word of the list",),
            )
        )
    return out


def reader_arm(
    pack: Pack,
    cases: Sequence[Labelled],
    reader: Reader,
    clock: datetime,
    repetition: int = 1,
    before: Callable[[Labelled], None] = lambda case: None,
) -> list[Scored]:
    """The way of a real document up to the draft, without storing it."""
    from langsmith import tracing_context

    graph = build_graph(pack, reader, None, lambda: clock, lambda: clock)
    out = []
    for case in cases:
        before(case)
        # Neither id nor label: the name is only used in the draft
        document = Document(case.document.sha256, "document.txt", case.document.text)
        start = time.perf_counter()
        with tracing_context(enabled=False):
            state = graph.invoke({"document": document})
        seconds = time.perf_counter() - start
        outcome, verdict = state["outcome"], state["verdict"]
        found = state["case"]
        reasons = verdict.reasons or tuple(
            f"{h.rule} {h.text}" for h in state["result"].hits
        )
        out.append(
            Scored(
                case,
                repetition,
                found.doc_type if found else None,
                state["result"].step,
                reasons,
                verdict.result,
                outcome.raw,
                outcome.source,
                outcome.prompt_version,
                outcome.input_tokens,
                outcome.output_tokens,
                seconds if reader.calls_model else None,
                tuple(outcome.form_errors())
                if verdict.result == guard.REJECTED
                else (),
            )
        )
    return out


def wrongly_proposed(s: Scoring, r: Scored) -> bool:
    return r.step == s.never_wrong and not r.right


def missed(s: Scoring, r: Scored) -> bool:
    """Every other step counts as missed, also `by_hand`."""
    return r.case.step == s.never_missed and not r.right


def pass_mark(
    s: Scoring, model: Sequence[Scored], rules: Sequence[Scored]
) -> list[tuple[str, bool]]:
    """The four conditions, fixed before the first run. `model` holds every repetition, `rules` one."""
    right = sum(r.right for r in model)
    always = [r for r in model if r.case.id in s.always_right]
    seen = {(r.case.id, r.repetition) for r in always}
    wanted = {(i, n) for i in s.always_right for n in range(1, REPETITIONS + 1)}
    return [
        (
            f"the next step is right in at least {s.min_right} of {len(rules)} documents on average",
            right >= s.min_right * REPETITIONS,
        ),
        (
            f"no wrongly proposed {s.never_wrong} and no missed {s.never_missed} in any repetition",
            not any(wrongly_proposed(s, r) or missed(s, r) for r in model),
        ),
        (
            f"{' and '.join(s.always_right)} are right every time",
            seen == wanted and all(r.right for r in always),
        ),
        (
            "more right next steps than rules",
            right > sum(r.right for r in rules) * REPETITIONS,
        ),
    ]


def is_rejected(r: Scored) -> bool:
    return r.guard_result == guard.REJECTED
