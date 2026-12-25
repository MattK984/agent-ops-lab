"""Document triage (PROJ-15): one proposal per new document, stored before it is sent.

    python -m doc_triage.run            # or: ops/run-job.sh docs-triage-daily --force
    python -m doc_triage.run --dry-run  # print the proposals; writes and sends nothing

    load -> extract -> guard -> facts -> memory -> decide -> render -> store -> deliver

One graph and one trace per document. The model only reads. Code checks its answer (guard.py), asks the
shared memory once (memory.py), chooses the next step (decide.py, then the three rules in briefing.py) and
writes the draft (draft.py). Nothing is released here: that needs a tap, and the approver's own database role.

Exit codes: 0 done · 1 stopped, or a document could not be processed · 3 stored, but not delivered."""

from __future__ import annotations

import argparse
import os
import sys
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO, TypedDict

from langgraph.graph import END, START, StateGraph

from doc_triage import briefing, decide, draft, guard, message, outbox
from doc_triage.dates import BERLIN
from doc_triage.findings import Findings, PostgresFindings
from doc_triage.intake import Document, read_inbox
from doc_triage.inventory import Inventory, load_inventory
from doc_triage.log import log
from doc_triage.memory import Memory, memory_from_env, off, question
from doc_triage.model import PROMPT_VERSION, TAG, LLMReader, Outcome, Reader
from doc_triage.settings import settings_from_env
from doc_triage.store import AgentStore, DryRunStore, Proposal, proposal_hash
from doc_triage.telegram import Bot

EXIT_FAILED, EXIT_NOT_DELIVERED = 1, 3
DRY_RUN = "dry run"
DEFAULT_INBOX = "/inbox"


class State(TypedDict, total=False):
    doc_id: str
    text: str
    outcome: Outcome
    verdict: guard.Verdict
    # not "facts" and "memory": the graph has nodes with these names
    checked: decide.Facts
    known: briefing.Known | None  # None: nothing to ask about this document
    decision: decide.Decision
    draft: str
    message: str
    undelivered: int


def build_graph(
    document: Document,
    *,
    proposal_id: int | None,
    run_id: int,
    trace_id: str | None,
    intake: datetime,
    store: AgentStore | None,
    bot: Bot | None,
    reader: Reader | None,
    inventory: Inventory,
    findings: Findings,
    memory: Memory = off,
) -> Any:
    """The graph of one document. Without a `store` (dry run) it ends after rendering."""
    shown_id = DRY_RUN if proposal_id is None else str(proposal_id)

    def load(state: State) -> State:
        return {"doc_id": document.doc_id, "text": document.text}

    def extract(state: State) -> State:
        if reader is None:
            return {"outcome": Outcome(None, "model off", answered=False)}
        outcome = reader(state["doc_id"], state["text"])
        if outcome.error:
            log(f"doc={state['doc_id']} {outcome.error}")
        return {"outcome": outcome}

    def check(state: State) -> State:
        if reader is None:
            return {"verdict": guard.Verdict(guard.OFF)}
        return {
            "verdict": guard.check(state["doc_id"], state["text"], state["outcome"])
        }

    def collect(state: State) -> State:
        return {
            "checked": decide.collect_facts(
                state["text"], state["outcome"], state["verdict"], inventory, findings
            )
        }

    def remember(state: State) -> State:
        asked = question(state["checked"])
        if asked is None:
            return {"known": None}
        return {"known": briefing.look_up(memory, asked, intake)}

    def choose(state: State) -> State:
        decision = decide.decide(state["checked"], state["verdict"], intake)
        known = state["known"]
        if known is not None:
            decision, known = briefing.apply(decision, known, intake)
        return {"decision": decision, "known": known}

    def render(state: State) -> State:
        facts, decision, known = state["checked"], state["decision"], state["known"]
        return {
            "draft": draft.render(
                shown_id, document, facts, decision, inventory.organisation, known
            ),
            "message": message.render(shown_id, document.name, facts, decision, known),
        }

    def save(state: State) -> State:
        assert store is not None and proposal_id is not None
        outcome, verdict, decision = (
            state["outcome"],
            state["verdict"],
            state["decision"],
        )
        facts = state["checked"].as_json()
        if state["known"] is not None:
            facts["memory"] = state["known"].as_json()
        proposal = Proposal(
            id=proposal_id,
            document=document,
            created_at=intake,
            model=reader.model if reader else "off",
            prompt_version=PROMPT_VERSION,
            answer=outcome.raw,
            guard_result=verdict.result,
            reasons=verdict.reasons,
            facts=facts,
            next_step=decision.next_step,
            rule=decision.rule,
            draft=state["draft"],
            hash=proposal_hash(
                document.sha256, facts, decision.next_step, state["draft"]
            ),
            input_tokens=outcome.input_tokens,
            output_tokens=outcome.output_tokens,
            trace_id=trace_id,
        )
        store.save_proposal(run_id, proposal, state["message"])
        return {}

    def deliver(state: State) -> State:
        assert store is not None and bot is not None
        return {"undelivered": outbox.flush(store, bot, intake, proposal_id)}

    g = StateGraph(State)
    steps: list[tuple[str, Any]] = [
        ("load", load),
        ("extract", extract),
        ("guard", check),
        ("facts", collect),
        ("memory", remember),
        ("decide", choose),
        ("render", render),
    ]
    if store is not None:
        steps += [("store", save), ("deliver", deliver)]
    previous = START
    for name, node in steps:
        g.add_node(name, node)
        g.add_edge(previous, name)
        previous = name
    g.add_edge(previous, END)
    return g.compile()


def run_triage(
    store: AgentStore | DryRunStore,
    inbox: Path,
    reader: Reader | None,
    inventory: Inventory,
    findings: Findings,
    bot: Bot | None,
    clock: Callable[[], datetime],
    *,
    dry_run: bool = False,
    intake_time: Callable[[Document], datetime] | None = None,
    memory: Memory = off,
    out: TextIO | None = None,
) -> int:
    """One run over the inbox; returns the exit code. `reader` is None if the model is off.

    `intake_time` replaces the clock per document (eval cases and tests have their own dates)."""
    now = clock()
    undelivered = 0
    writer: AgentStore | None = None
    if not dry_run:
        if bot is None:
            raise SystemExit("DOCS_BOT_TOKEN / DOCS_APPROVER_CHAT_ID are not set")
        assert not isinstance(store, DryRunStore)
        writer = store
        undelivered = outbox.flush(
            writer, bot, now
        )  # what an earlier run could not send

    content = read_inbox(inbox)
    for r in content.refused:
        log(f"file={r.name!r} refused: {r.reason}")
    known = store.known([d.sha256 for d in content.documents])
    new = [d for d in content.documents if d.sha256 not in known]
    run_id = writer.start_run(now, content.refused) if writer else 0

    failed: list[str] = []
    try:
        for document in new:
            intake = intake_time(document) if intake_time else clock()
            proposal_id = writer.next_proposal_id() if writer else None
            trace_id = str(uuid.uuid4()) if writer else None
            graph = build_graph(
                document,
                proposal_id=proposal_id,
                run_id=run_id,
                trace_id=trace_id,
                intake=intake,
                store=writer,
                bot=bot,
                reader=reader,
                inventory=inventory,
                findings=findings,
                memory=memory,
            )
            try:
                state = _invoke(graph, document, proposal_id, trace_id)
            except Exception as exc:  # noqa: BLE001 - one bad document must not stop the others
                # not stored, or stored and still pending: the next run takes care of it
                log(f"doc={document.doc_id} failed: {type(exc).__name__}: {exc}"[:500])
                failed.append(document.doc_id)
                continue
            undelivered += state.get("undelivered", 0)
            if dry_run:
                _print_proposal(document, state, out or sys.stdout)
            else:
                log(
                    f"proposal={proposal_id} doc={document.doc_id} "
                    f"guard={state['verdict'].result} next_step={state['decision'].next_step} "
                    f"trace={trace_id}"
                )
    except BaseException as exc:
        if writer:
            writer.finish_run(run_id, "failed", clock(), type(exc).__name__)
        raise
    if writer:
        error = f"not processed: {', '.join(failed)}" if failed else None
        writer.finish_run(run_id, "failed" if failed else "ok", clock(), error)
    log(
        f"documents={len(content.documents)} new={len(new)} refused={len(content.refused)} "
        f"failed={len(failed)} undelivered={undelivered}"
    )
    if failed:
        return EXIT_FAILED
    return EXIT_NOT_DELIVERED if undelivered else 0


def _invoke(
    graph: Any, document: Document, proposal_id: int | None, trace_id: str | None
) -> Any:
    """One trace per document. It carries the proposal id, and the proposal stores the trace id."""
    if trace_id is None:
        with _no_tracing():
            return graph.invoke({})
    return graph.invoke(
        {},
        config={
            "run_name": TAG,
            "run_id": trace_id,
            "tags": [TAG],
            "metadata": {
                "prompt_version": PROMPT_VERSION,
                "proposal_id": proposal_id,
                "doc_id": document.doc_id,
            },
        },
    )


def _no_tracing() -> Any:
    """A dry run sends nothing, so it leaves no LangSmith trace either."""
    from langsmith import tracing_context

    return tracing_context(enabled=False)


def _print_proposal(document: Document, state: State, out: TextIO) -> None:
    print(f"===== {document.name}", file=out)
    print(message.plain(state["message"]), file=out)
    print(f"\n----- draft\n{state['draft']}", file=out)


def main(argv: list[str] | None = None) -> None:
    from doc_triage.db import AGENT, PostgresAgentStore, connect

    parser = argparse.ArgumentParser(prog="python -m doc_triage.run")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the proposals; write and send nothing",
    )
    args = parser.parse_args(argv)
    settings = settings_from_env()
    bot = None if args.dry_run else Bot.from_env()
    if bot is None and not args.dry_run:
        raise SystemExit("DOCS_BOT_TOKEN / DOCS_APPROVER_CHAT_ID are not set")
    if settings.model_on and not os.getenv("ANTHROPIC_API_KEY"):
        raise SystemExit("ANTHROPIC_API_KEY is not set (DOCS_LLM=off runs without it)")
    inventory = load_inventory(settings.inventory)
    conn = connect(AGENT, read_only=args.dry_run)
    store = PostgresAgentStore(conn)
    try:
        code = run_triage(
            DryRunStore(store) if args.dry_run else store,
            Path(os.getenv("DOCS_INBOX") or DEFAULT_INBOX),
            LLMReader(settings.model) if settings.model_on else None,
            inventory,
            PostgresFindings.from_env(),
            bot,
            lambda: datetime.now(UTC).astimezone(BERLIN),
            dry_run=args.dry_run,
            memory=memory_from_env(),
        )
    finally:
        conn.close()
        from langchain_core.tracers.langchain import wait_for_all_tracers

        wait_for_all_tracers()
    raise SystemExit(code)


if __name__ == "__main__":
    main()
