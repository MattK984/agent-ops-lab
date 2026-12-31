"""Score the labelled cases of the pack.

    python -m intake.evaluate                     # or: ./intake.sh eval. Stored answers, no key, no network
    python -m intake.evaluate --model             # the real model, 3 repetitions, and the pass mark
    python -m intake.evaluate --model --record    # also hands two files to intake.sh, see below
    python -m intake.evaluate --seen ...          # the same with the seen set: a regression check and no proof
    python -m intake.evaluate --unseen ...        # the same with documents that were never used for a change, if any

Two arms: `rules`, a baseline without a model, and the answers that go the way of a real document up to the
draft. Every arm uses the clock of the demo. A missed pass mark is a result, not an error: exit 0.

This program can't write to the computer, so both files go to the standard output, and intake.sh writes them. The
recording has one line per document after "record: ", the wrong and rejected answers of all repetitions come after
"wrong answer: ". At the very end "recorded" and "wrong answers recorded" say that all lines are there."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from decimal import Decimal
from statistics import median
from typing import Any

from intake import experiment, settings
from intake.answer import (
    KEPT_ANSWERS,
    Outcome,
    Reader,
    StoredAnswers,
    answer_lines,
)
from intake.guard import NO_ANSWER
from intake.mode import DEMO
from intake.model import ModelReader, ModelStopped
from intake.pack import (
    BY_HAND,
    Field,
    Pack,
    Scoring,
    with_seen_cases,
    with_unseen_cases,
)
from intake.report import show_dollars
from intake.scoring import (
    REPETITIONS,
    Labelled,
    Scored,
    is_rejected,
    load_cases,
    missed,
    pass_mark,
    reader_arm,
    rules_arm,
    scoring_of,
    wrongly_proposed,
)
from intake.settings import Prices
from intake.text import clean, shorten

NOT_JUDGED = "pass mark: not judged, it needs 3 repetitions of the real model (--model)"
CASES = {"--seen": with_seen_cases, "--unseen": with_unseen_cases}
Say = Callable[[str], None]


def _cost(rows: Sequence[Scored], prices: Prices, live: bool) -> list[str]:
    called = [r for r in rows if r.called]
    if not called:
        return ["  cost: none, no model was called"]
    if not live:
        return ["  cost: none now, the answers of a model were recorded earlier"]
    known = [
        (r.input_tokens, r.output_tokens)
        for r in called
        if r.input_tokens is not None and r.output_tokens is not None
    ]
    tokens_in, tokens_out = sum(i for i, _ in known), sum(o for _, o in known)
    if not known:
        lines = ["  cost: unknown: no call has a token count"]
    elif prices.problem:
        lines = [f"  cost: unknown: {prices.problem}"]
    else:
        total: Decimal = prices.cost(tokens_in, tokens_out)
        lines = [f"  cost: {show_dollars(total)} for {len(known)} calls"]
    if known:
        lines.append(f"  tokens: {tokens_in:,} in, {tokens_out:,} out")
    if missing := len(called) - len(known):
        lines.append(f"  calls without a token count, not in the cost: {missing}")
    return lines


def summary(
    name: str,
    s: Scoring,
    rows: Sequence[Scored],
    prices: Prices,
    *,
    live: bool,
) -> list[str]:
    """Every score of one arm, as counts over all repetitions, and one line per wrong case or rejected answer."""
    total = len(rows)
    repetitions = max(r.repetition for r in rows)
    lost = [r for r in rows if missed(s, r)]
    seconds = [r.seconds for r in rows if r.seconds is not None]
    each = f", {repetitions} repetitions" if repetitions > 1 else ""
    out = [
        f"{name} ({total // repetitions} documents{each})",
        f"  right document type: {sum(r.doc_type == r.case.doc_type for r in rows)} of {total}",
        f"  right next step: {sum(r.right for r in rows)} of {total}",
        f"  wrongly proposed {s.never_wrong}: {sum(wrongly_proposed(s, r) for r in rows)}",
        f"  missed {s.never_missed}: {len(lost)} (of these {BY_HAND}: {sum(r.step == BY_HAND for r in lost)})",
        f"  rejected by the guard: {sum(map(is_rejected, rows))}",
        *_cost(rows, prices, live),
        "  time per document: "
        + (f"{median(seconds):.1f} s (median)" if seconds else "not measured"),
    ]
    for r in rows:
        # A rejected answer counts as right if a person is the right step. It is named all the same
        if _is_wrong(r):
            where = f", repetition {r.repetition}" if repetitions > 1 else ""
            who = "guard: " if is_rejected(r) else ""
            reasons = clean("; ".join(r.reasons))
            if r.form_errors:
                reasons += f" ({shorten(clean(', '.join(r.form_errors)), 200)})"
            out.append(
                f"  {'rejected' if r.right else 'wrong'}: {r.case.id}{where}: {r.step}, label {r.case.step} ({who}{reasons})"
            )
    return out


def _is_wrong(r: Scored) -> bool:
    """Also a rejected answer whose step is right by chance."""
    return not r.right or is_rejected(r)


def _judgement(f: Field, r: Scored) -> str:
    """What the model itself answered, also if the guard rejected it. Never a text that the pack does not know."""
    answer = Outcome(r.raw, r.source).answer
    given = answer.filled().get(f.name) if answer else None
    if given is None:
        return "missing"
    return given.value if given.value in f.choices else "not allowed"


def judgements(pack: Pack, rows: Sequence[Scored]) -> list[str]:
    """For each field that always needs an answer, one line per document in which not every answer is the one that needs
    no quote. The steps don't show a wrong one: another check of the pack can lead to the same step."""
    every = [f for t in pack.document_types for f in t.fields if f.always]
    out = []
    for f in {f.name: f for f in every}.values():
        answers: dict[str, list[str]] = {}
        for r in rows:
            answers.setdefault(r.case.id, []).append(_judgement(f, r))
        listed = {i: a for i, a in answers.items() if set(a) != {f.unquoted_choice}}
        out += [f"{f.name}: {i}: {', '.join(a)}" for i, a in listed.items()]
        if len(listed) < len(answers):
            out.append(
                f"{f.name}: {f.unquoted_choice} every time in all other documents"
            )
    return out


def wrong_answers(rows: Sequence[Scored]) -> list[str]:
    """One line for every wrong step and every rejected answer, with the answer as it came."""
    return [
        json.dumps(
            {
                "case": r.case.id,
                "repetition": r.repetition,
                "step": r.step,
                "label": r.case.step,
                "reasons": list(r.reasons),
                "answer": r.raw,
            },
            ensure_ascii=False,
        )
        for r in rows
        if _is_wrong(r)
    ]


def recording(pack: Pack, first: Sequence[Scored]) -> list[str] | None:
    """The lines of the first repetition in the format of the pack's answers, without the documents whose answer
    stays written by hand. None if a call gave no answer at all: a recording has every document or none."""
    path = pack.folder / KEPT_ANSWERS
    kept = {row["document"] for row in answer_lines(path)} if path.is_file() else set()
    rows = [r for r in first if r.case.document.sha256 not in kept]
    if any(r.guard_result == NO_ANSWER for r in rows):
        return None
    return [
        json.dumps(
            {
                "document": r.case.document.sha256,
                "source": r.source,
                "prompt_version": r.prompt_version,
                "input_tokens": r.input_tokens,
                "output_tokens": r.output_tokens,
                "step": r.step,
                "answer": r.raw,
            },
            ensure_ascii=False,
        )
        for r in rows
    ]


def _ask_the_model(
    pack: Pack, cases: Sequence[Labelled], reader: Reader, clock: Any, say: Say
) -> list[Scored]:
    current = ""

    def before(case: Labelled) -> None:
        nonlocal current
        current = f"{case.id}.txt"

    out: list[Scored] = []
    try:
        for n in range(1, REPETITIONS + 1):
            out += reader_arm(pack, cases, reader, clock, n, before)
            say(f"Repetition {n} of {REPETITIONS} is done.")
    except ModelStopped as exc:
        raise SystemExit(
            f"error: The eval stopped at {current}: {exc}. There is no verdict and no recording."
        ) from None
    except Exception as exc:  # noqa: BLE001 - one clear line, without the text of the error
        raise SystemExit(
            f"error: The eval stopped at {current}: {type(exc).__name__}. There is no verdict and no recording."
        ) from None
    return out


def run(
    pack: Pack,
    clock: Any,
    env: Mapping[str, str],
    *,
    model: bool = False,
    record: bool = False,
    reader: Reader | None = None,
    client: Any = None,
    say: Say = print,
) -> None:
    s, cases, prices = scoring_of(pack), load_cases(pack), settings.prices_from_env(env)
    rules = rules_arm(pack, cases)
    if not model:
        stored = reader_arm(pack, cases, StoredAnswers.of(pack), clock)
        for name, rows in (("rules", rules), ("stored answers", stored)):
            for line in summary(name, s, rows, prices, live=False):
                say(line)
        for line in judgements(pack, stored):
            say(line)
        say(NOT_JUDGED)
        return
    reader = reader or ModelReader(pack, settings.model_from_env(env))
    say(
        f"{len(cases)} example documents go to the model provider (Anthropic), {REPETITIONS} times each."
    )
    rows = _ask_the_model(pack, cases, reader, clock, say)
    source = next(r.source for r in rows)
    version = next(r.prompt_version for r in rows)
    for line in summary("rules", s, rules, prices, live=True):
        say(line)
    for line in summary(f"model {source}, {version}", s, rows, prices, live=True):
        say(line)
    for line in judgements(pack, rows):
        say(line)
    conditions = pass_mark(s, rows, rules)
    for text, ok in conditions:
        say(f"{'ok' if ok else 'missed'}: {text}")
    say(f"pass mark: {'passed' if all(ok for _, ok in conditions) else 'missed'}")
    if record:
        lines = recording(pack, [r for r in rows if r.repetition == 1])
        if lines is None:
            say(
                "Nothing was recorded: in the first repetition a call gave no answer in time."
            )
        for line in lines or []:
            say(f"record: {line}")
        for line in wrong_answers(rows):
            say(f"wrong answer: {line}")
        if lines is not None:
            say("recorded")
        say("wrong answers recorded")
    if client or env.get("LANGSMITH_API_KEY"):
        say(experiment.store(s, cases, rows, prices, env, client))


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    choose = CASES.get(args[0]) if args else None
    options = args[1:] if choose else args
    if options not in ([], ["--model"], ["--model", "--record"]):
        raise SystemExit("error: usage: [--seen | --unseen] [--model [--record]]")
    settings.drop_empty()
    # Pack and clock come from the same place as in the demo
    pack = settings.pack_from_env()
    if choose:
        pack = choose(pack)
    clock = settings.clock_from_env(DEMO)
    run(
        pack,
        clock,
        os.environ,
        model="--model" in args,
        record="--record" in args,
        say=lambda line: print(line, flush=True),
    )


if __name__ == "__main__":
    main()
