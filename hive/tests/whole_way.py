"""The whole way through both packages: the real document triage asks the real MCP server over HTTP on this
computer. Two memories: test_whole_way.py keeps everything in Python, test_db_pg.py uses Postgres."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from doc_triage import audit
from doc_triage.evals.cases import MEMORY_CASES_FILE, load_cases
from doc_triage.memory import McpMemory
from mcp_helpers import TRIAGE, Lines, running, tools
from sample_documents import ANSWERS
from sample_memory_cases import MEMORY_ANSWERS
from support import (
    CASES,
    Clock,
    FakeReader,
    Telegram,
    approver,
    fill_inbox,
    tap,
    triage,
)

from hive.times import BERLIN

R1 = "the asset is already booked at that time; please suggest another time"
REQUEST = CASES["d07"].text  # Nordhang, plc-press-01, Jan 19, 09:00 to 11:00
# Auental, the same asset, 10:00 to 12:00. The second text is another document with the same request
OVERLAPPING = next(c for c in load_cases(MEMORY_CASES_FILE) if c.id == "m01").text
SAME_RUN = OVERLAPPING + "\nThank you.\n"
ANSWERED: dict[str, Any] = {
    REQUEST: ANSWERS["d07"],
    OVERLAPPING: MEMORY_ANSWERS["m01"],
    SAME_RUN: MEMORY_ANSWERS["m01"],
}


def at(day: int, hour: int, minute: int = 0) -> datetime:
    return datetime(2027, 1, day, hour, minute, tzinfo=BERLIN)


def proposals(store: Any) -> list[tuple[int, str, str, str, dict[str, Any], str]]:
    return [
        (p.id, p.next_step, p.rule, p.hash, p.facts, p.draft)
        for p in store.proposals.values()
    ]


def whole_way(
    store: Any,
    decisions: Any,
    stored: Callable[[], list[Any]],
    sync_memory: Callable[[datetime], None],
    open_memory: Callable[[], Any],
    folder: Path,
) -> Lines:
    """Sync, briefing, proposal, approval, next sync, and then the overlap is found."""
    clock, telegram, lines = Clock(), Telegram(), Lines()
    server = tools(open_memory, lines, now=lambda: clock.now)
    with running(server) as url:
        memory = McpMemory(f"{url}/mcp", TRIAGE)

        def run(now: datetime, texts: dict[str, str]) -> None:
            clock.now = now
            inbox = fill_inbox(folder / f"in-{now:%d}", texts)
            code = triage(
                store, inbox, FakeReader(ANSWERED), telegram, now, memory=memory
            )
            assert code == 0

        sync_memory(at(15, 7, 5))
        run(at(15, 8), {"a.txt": REQUEST, "b.txt": SAME_RUN})
        first, second = stored()
        # the known limit: two overlapping requests in one run don't see each other
        assert (first[1], second[1]) == ("grant", "grant")
        assert first[4]["memory"]["status"] == second[4]["memory"]["status"]
        assert first[4]["memory"]["status"] == "answered"
        assert first[4]["memory"]["last_sync"] == at(15, 7, 5).isoformat()

        clock.now = at(15, 9)
        data = telegram.buttons(0)["approve"]
        assert data == f"a:{first[0]}:{first[3][:16]}"
        approver(decisions, telegram, clock).handle(tap(data))

        sync_memory(at(16, 7, 5))
        run(at(16, 8), {"c.txt": OVERLAPPING})
        third = stored()[2]
        assert (third[1], third[2]) == ("ask", R1)
        assert third[4]["memory"]["step_before"] == "grant"
        assert third[4]["memory"]["rules"] == [
            {"rule": "R1", "step": "ask", "reason": R1, "sources": ["docs.releases#1"]}
        ]
        assert R1 in third[5] and "Nordhang" not in third[5]
        text = telegram.bodies("sendMessage")[-1]["text"]
        assert (
            "- plc-press-01 is booked from 2027-01-19 09:00 to 2027-01-19 11:00 "
            "[docs.releases#1, approved]: Nordhang Press Systems"
        ) in text
        assert "Last sync of the shared memory: 2027-01-16 07:05\n- " in text
        assert any("rule R1 applied" in x for x in audit._memory(third[4]))

    # one question per document, as the client of the triage, and nobody's name or token in the log
    assert len(lines) == 3 and all(
        " client=docs tool=before_you_decide " in x and " result=ok " in x
        for x in lines
    )
    joined = "\n".join(lines)
    for secret in (TRIAGE, "Jana", "Beispiel", "Paul", "Muster"):
        assert secret not in joined
    return lines
