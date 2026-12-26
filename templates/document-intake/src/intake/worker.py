"""The worker: one proposal per new document. It can propose and nothing else.

    python -m intake.worker        # or: ./intake.sh demo

    intake -> read -> guard -> facts -> rules -> draft -> store

One LangGraph run per document. An answer only supplies fields. Code checks them (guard.py), chooses the step
(rules.py) and fills in the draft (draft.py). Nothing is released here: that needs a person, and the database
role of the review page.

Exit codes: 0 done, 1 stopped or a document could not be processed."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypedDict

import psycopg
from langgraph.graph import END, START, StateGraph

from intake import dates, decide, draft, guard, rules, settings
from intake.answer import Outcome, Reader, StoredAnswers
from intake.documents import Document, read_folder
from intake.pack import Case, Pack, Result
from intake.store import NewProposal, WorkerStore, proposal_hash

EXPIRED = (
    "Every open proposal is older than 7 days and can't be approved any more. "
    "./intake.sh reset deletes the data of the demo, then ./intake.sh demo starts again."
)
Clock = Callable[[], datetime]


class State(TypedDict, total=False):
    # no key may have the name of a node
    document: Document
    outcome: Outcome
    verdict: guard.Verdict
    case: Case | None  # None: no usable answer
    result: Result
    text: str | None
    proposal_id: int


def facts_of(
    outcome: Outcome, case: Case | None, result: Result, clock: datetime
) -> dict[str, Any]:
    """Everything the page shows apart from step and draft. Stored, and part of the hash."""
    answer = outcome.answer if case else None
    return {
        "source": outcome.source,
        "clock": dates.show(clock),
        "doc_type": case.doc_type if case else None,
        "summary": answer.summary if answer else None,
        "fields": {
            name: {"value": v.value, "quote": v.quote}
            for name, v in (case.fields if case else {}).items()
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
    pack: Pack, reader: Reader, store: WorkerStore, clock: datetime, now: Clock
) -> Any:
    def take_in(state: State) -> State:
        return {"document": state["document"]}

    def read(state: State) -> State:
        return {"outcome": reader.read(state["document"])}

    def check(state: State) -> State:
        return {"verdict": guard.check(pack, state["document"].text, state["outcome"])}

    def collect(state: State) -> State:
        answer = state["outcome"].answer
        if state["verdict"].result != guard.PASSED or answer is None:
            return {"case": None}
        return {"case": rules.collect(pack, state["document"], answer, clock)}

    def choose(state: State) -> State:
        case = state["case"]
        if case is None:
            return {"result": rules.without_answer(state["verdict"])}
        return {"result": rules.choose(pack, case)}

    def write(state: State) -> State:
        case = state["case"]
        return {"text": draft.render(pack, case, state["result"]) if case else None}

    def save(state: State) -> State:
        document, outcome = state["document"], state["outcome"]
        result = state["result"]
        facts = facts_of(outcome, state["case"], result, clock)
        proposal_id = store.save_proposal(
            NewProposal(
                document=document,
                created_at=now(),
                clock=clock,
                answer=outcome.raw,
                source=outcome.source,
                guard_result=state["verdict"].result,
                guard_reasons=list(state["verdict"].reasons),
                facts=facts,
                next_step=result.step,
                draft=state["text"],
                hash=proposal_hash(document.sha256, facts, result.step, state["text"]),
                input_tokens=outcome.input_tokens,
                output_tokens=outcome.output_tokens,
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
        ("store", save),
    ]
    previous = START
    for name, node in nodes:
        g.add_node(name, node)
        g.add_edge(previous, name)
        previous = name
    g.add_edge(previous, END)
    return g.compile()


def _now() -> datetime:
    return datetime.now(UTC)


def run(
    pack: Pack,
    folder: Path,
    reader: Reader,
    store: WorkerStore,
    clock: datetime,
    now: Clock = _now,
    out: Callable[[str], None] = print,
) -> int:
    """Read every new document in the folder once; returns the exit code. `clock` is what the rules take as
    "now", `now` is the real time."""
    found = read_folder(folder)
    store.save_refused(found.refused, now())
    for r in found.refused:
        out(f"{r.name}: refused, {r.reason}")
    for name, first in found.repeated:
        out(f"{name}: the same content as {first}, read once")
    known = store.known([d.sha256 for d in found.documents])
    graph = build_graph(pack, reader, store, clock, now)
    failed = 0
    for document in found.documents:
        if document.sha256 in known:
            continue
        try:
            state = graph.invoke({"document": document})
        except psycopg.OperationalError:
            raise  # no database: stop, the next run starts with this document
        except Exception as exc:  # noqa: BLE001 - one bad document must not stop the others
            out(f"{document.name}: failed, nothing stored ({type(exc).__name__})")
            failed += 1
            continue
        out(
            f"{document.name}: proposal {state['proposal_id']}, "
            f"next step {state['result'].step}"
        )
    waiting = store.open_since()
    if waiting and all(decide.is_too_old(at, now()) for at in waiting):
        out(EXPIRED)
    return 1 if failed else 0


def main() -> None:
    from intake import db

    pack = settings.pack_from_env()
    clock = settings.clock_from_env()
    store = db.PostgresWorkerStore(db.start(db.WORKER))
    try:
        code = run(
            pack,
            pack.folder / "documents",
            StoredAnswers(pack.folder / "answers.jsonl"),
            store,
            clock,
            out=lambda line: print(f"intake: {line}"),  # intake.sh shows these lines
        )
    except psycopg.OperationalError:
        raise SystemExit("error: the connection to the database was lost") from None
    if code:
        raise SystemExit("error: a document could not be processed, see above")


if __name__ == "__main__":
    main()
