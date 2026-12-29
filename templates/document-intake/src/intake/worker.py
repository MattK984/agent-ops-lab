"""The worker: one proposal per new document. It can propose and nothing else.

    python -m intake.worker        # or: ./intake.sh demo, and ./intake.sh run for real use

    intake -> read -> guard -> facts -> rules -> draft -> store

One LangGraph run per document. An answer only supplies fields. Code checks them (guard.py), chooses the step
(rules.py) and fills in the draft (draft.py). Nothing is released here: that needs a person, and the database
role of the review page.

The demo reads the documents of the pack with stored answers and a fixed clock. Real use reads the inbox with the
real model and the real time.

Exit codes: 0 done, 1 stopped or a document could not be processed."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypedDict

import psycopg
from langgraph.graph import END, START, StateGraph

from intake import dates, decide, draft, guard, rules, settings
from intake.answer import Outcome, Reader, StoredAnswers
from intake.documents import Document, read_folder
from intake.mode import Mode
from intake.model import ModelReader, ModelStopped
from intake.pack import Case, Pack, Result, Value
from intake.store import NewProposal, WorkerStore, proposal_hash
from intake.text import clean

EXPIRED = "Every open proposal is older than 7 days and can't be approved any more."
LOST = "the connection to the database was lost"
Clock = Callable[[], datetime]


class Stopped(RuntimeError):
    """The run has ended before the last document. The text says why, in one line."""


class State(TypedDict, total=False):
    # no key may have the name of a node
    document: Document
    trace_id: str | None
    clock: datetime  # what the rules take as "now"
    outcome: Outcome
    verdict: guard.Verdict
    case: Case | None  # None: no usable answer
    result: Result
    text: str | None
    proposal_id: int


def _field_facts(v: Value) -> dict[str, str | None]:
    """No key for a passage that was not given: the hash is then the one of the time before there was such a key."""
    date = {} if v.date_quote is None else {"date_quote": v.date_quote}
    return {"value": v.value, "quote": v.quote} | date


def facts_of(
    outcome: Outcome, case: Case | None, result: Result, clock: datetime
) -> dict[str, Any]:
    """Everything the page shows apart from step and draft. Stored, and part of the hash."""
    answer = outcome.answer if case else None
    note = {"note": outcome.note} if outcome.note else {}
    return note | {
        "source": outcome.source,
        "clock": dates.show(clock),
        "doc_type": case.doc_type if case else None,
        "summary": answer.summary if answer else None,
        "fields": {
            name: _field_facts(v) for name, v in (case.fields if case else {}).items()
        },
        "entries": [
            {
                "id": e.id,
                "title": e.title,
                "details": [list(d) for d in e.details],
                "counts": e.counts,
            }
            for e in (case.entries if case else ())
        ],
        "hits": [{"rule": h.rule, "text": h.text} for h in result.hits],
        "open_points": [{"rule": h.rule, "text": h.text} for h in result.open_points],
    }


def build_graph(
    pack: Pack, reader: Reader, store: WorkerStore | None, clock: Clock, now: Clock
) -> Any:
    """`clock` gives what the rules take as "now", `now` the real time. Without a store the way ends with the
    draft: that is what the eval runs."""

    def take_in(state: State) -> State:
        return {"clock": clock()}

    def read(state: State) -> State:
        return {"outcome": reader.read(state["document"])}

    def check(state: State) -> State:
        return {"verdict": guard.check(pack, state["document"].text, state["outcome"])}

    def collect(state: State) -> State:
        answer = state["outcome"].answer
        if state["verdict"].result != guard.PASSED or answer is None:
            return {"case": None}
        return {"case": rules.collect(pack, state["document"], answer, state["clock"])}

    def choose(state: State) -> State:
        case = state["case"]
        if case is None:
            return {"result": rules.without_answer(state["verdict"])}
        return {"result": rules.choose(pack, case)}

    def write(state: State) -> State:
        case = state["case"]
        return {"text": draft.render(pack, case, state["result"]) if case else None}

    def save(state: State) -> State:
        assert store is not None
        document, outcome = state["document"], state["outcome"]
        result = state["result"]
        facts = facts_of(outcome, state["case"], result, state["clock"])
        proposal_id = store.save_proposal(
            NewProposal(
                document=document,
                created_at=now(),
                clock=state["clock"],
                answer=outcome.raw,
                source=outcome.source,
                guard_result=state["verdict"].result,
                guard_reasons=list(state["verdict"].reasons),
                facts=facts,
                next_step=result.step,
                draft=state["text"],
                hash=proposal_hash(document.sha256, facts, result.step, state["text"]),
                prompt_version=outcome.prompt_version,
                input_tokens=outcome.input_tokens,
                output_tokens=outcome.output_tokens,
                trace_id=state.get("trace_id"),
            )
        )
        return {"proposal_id": proposal_id}

    g = StateGraph(State)
    nodes: list[tuple[str, Any]] = [
        ("intake", take_in),
        ("read", read),
        ("guard", check),
        ("facts", collect),
        ("rules", choose),
        ("draft", write),
    ]
    if store is not None:
        nodes.append(("store", save))
    previous = START
    for name, node in nodes:
        g.add_node(name, node)
        g.add_edge(previous, name)
        previous = name
    g.add_edge(previous, END)
    return g.compile()


def _now() -> datetime:
    return datetime.now(UTC)


def _review_hint(mode: Mode, there_is_something: bool) -> str:
    return f" See what is stored with {mode.review}." if there_is_something else ""


def _process(graph: Any, document: Document, tracing: bool) -> State:
    """One document, and one trace with the id that the proposal stores."""
    from langsmith import tracing_context

    trace_id = uuid.uuid4() if tracing else None
    config = {"run_id": trace_id, "run_name": "document-intake"} if trace_id else {}
    with tracing_context(enabled=tracing):
        return graph.invoke(
            {"document": document, "trace_id": str(trace_id) if trace_id else None},
            config=config,
        )


def run(
    pack: Pack,
    folder: Path,
    reader: Reader,
    store: WorkerStore,
    clock: datetime | None,
    now: Clock = _now,
    out: Callable[[str], None] = print,
    *,
    mode: Mode,
    tracing: bool = False,
) -> int:
    """Read every new document in the folder once; returns the exit code. `clock` is the fixed time that the
    rules of the demo take as "now"; in real use it is None, and they take the time of the intake."""
    if reader.calls_model != mode.real:
        raise SystemExit(
            "error: real use refuses stored answers"
            if mode.real
            else "error: the demo refuses a model"
        )
    if (clock is None) != mode.real:
        raise SystemExit("error: a fixed clock is for the demo, and only for it")

    def rules_clock() -> datetime:
        return clock or now().astimezone(dates.BERLIN)

    found = read_folder(folder)
    try:
        known = store.known([d.sha256 for d in found.documents])
        new = [d for d in found.documents if d.sha256 not in known]
        if mode.real:  # before the first call, and before every other line
            out(_announcement(len(new)))
        store.save_refused(found.refused, now())
    except psycopg.OperationalError:
        raise Stopped(LOST) from None
    for r in found.refused:
        out(f"{clean(r.name)}: refused, {r.reason}")
    for name, first in found.repeated:
        out(f"{clean(name)}: the same content as {clean(first)}, read once")
    graph = build_graph(pack, reader, store, rules_clock, now)
    saved = failed = 0
    for document in new:
        name = clean(document.name)
        try:
            state = _process(graph, document, tracing)
        except psycopg.OperationalError:  # the next run starts with this document
            hint = _review_hint(mode, mode.real and saved > 0)
            raise Stopped(f"{LOST}{'.' if hint else ''}{hint}") from None
        except ModelStopped as exc:
            hint = _review_hint(mode, saved > 0 or bool(store.open_since()))
            raise Stopped(
                f"The run stopped at {name}: {exc}. Nothing is stored for this document, the next run reads it "
                f"again.{hint}"
            ) from None
        except Exception as exc:  # noqa: BLE001 - one bad document must not stop the others
            out(f"{name}: failed, nothing stored ({type(exc).__name__})")
            failed += 1
            continue
        saved += 1
        out(
            f"{name}: proposal {state['proposal_id']}, next step {state['result'].step}"
        )
    waiting = store.open_since()
    if waiting and all(decide.is_too_old(at, now()) for at in waiting):
        out(f"{EXPIRED} {mode.expired}")
    if failed and mode.real:
        hint = _review_hint(mode, bool(waiting))
        raise Stopped(f"A document could not be processed, see above.{hint}")
    return 1 if failed else 0


def _announcement(count: int) -> str:
    if count == 0:
        return "No new document, so nothing is sent to the model provider."
    return (
        f"{count} new {'document' if count == 1 else 'documents'} will be sent to the model provider (Anthropic), "
        "with the full text."
    )


def _say(line: str) -> None:
    print(f"intake: {line}", flush=True)  # intake.sh shows these lines


def main() -> None:
    from intake import db

    mode = settings.mode_from_env()
    settings.drop_empty()
    pack = settings.pack_from_env()
    clock = settings.clock_from_env(mode)
    folder = settings.documents_from_env(mode, pack)
    tracing = settings.tracing_from_env(mode)
    reader: Reader = (
        ModelReader(pack, settings.model_from_env())
        if mode.real
        else StoredAnswers.of(pack)
    )
    store = db.PostgresWorkerStore(db.start(db.WORKER, mode))
    try:
        code = run(
            pack, folder, reader, store, clock, out=_say, mode=mode, tracing=tracing
        )
    except Stopped as exc:
        raise SystemExit(f"error: {exc}") from None
    except psycopg.OperationalError:
        raise SystemExit(f"error: {LOST}") from None
    finally:
        if tracing:
            from langchain_core.tracers.langchain import wait_for_all_tracers

            wait_for_all_tracers()
    if code:
        raise SystemExit("error: a document could not be processed, see above")


if __name__ == "__main__":
    main()
