"""What the shared memory answers in every eval case of the document triage (PROJ-19). Also a script:

    uv run python tests/make_case_memory.py       # writes the committed file again

Each case has its own memory: the sample memory plus only the facts of its row in Appendix A, synced at 07:05
on the date of the document and asked at 08:00, as on the server. Nothing that a source recorded after that
sync is in it, so no document finds itself. The question is the one that a careful reader's answers lead to.
`tests/test_case_memory.py` makes the file again and compares."""

from __future__ import annotations

import io
import json
import os
import sys
from contextlib import contextmanager, redirect_stderr
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

if __name__ == "__main__":
    HERE = Path(__file__).resolve().parent
    sys.path[:0] = [
        str(HERE),
        str(HERE.parents[1] / "agents" / "doc_triage" / "tests"),
    ]
    os.environ["LANGSMITH_TRACING"] = "false"

from doc_triage.evals.cases import (
    MEMORY_ANSWERS_FILE,
    MEMORY_CASES_FILE,
    fixture_findings,
    intake_time,
    load_cases,
    to_document,
)
from doc_triage.memory import NotAsked, Question
from doc_triage.run import build_graph
from helpers import analysis, event, grant
from sample_documents import ANSWERS
from sample_hive import SUPPLIERS, SamplePlant, sample_docs, sample_plant, sync
from sample_memory_cases import MEMORY_ANSWERS
from support import INVENTORY, FakeReader

from hive import times
from hive.ask import as_json
from hive.memory import MemoryStore
from hive.questions import Asker, Briefing
from hive.sources import docs

ALL_ANSWERS = ANSWERS | MEMORY_ANSWERS
CASES = {c.id: c for c in [*load_cases(), *load_cases(MEMORY_CASES_FILE)]}


def _rejected_request(at: datetime) -> docs.DocsRows:
    """A request of Tannau for plc-pack-01, read the day before and rejected at that time."""
    row = grant(
        101,
        "2026-10-01T08:00",
        "2026-10-01T10:00",
        file_name="earlier-request.txt",
        company="Tannau Packaging Machines",
        person="Tim Beispielmann",
        rule="a named person, an asset and a session of at most 8 hours",
        assets=["plc-pack-01"],
        created_at=at - timedelta(days=1),
    )
    return docs.DocsRows([], [row], [docs.DecisionRow(101, 101, "reject", at)], [])


def _more_docs(case_id: str, intake: datetime) -> docs.DocsRows:
    """The column "The memory knows", as far as it is about documents."""
    if case_id in ("m07", "m08"):
        return _rejected_request(intake + timedelta(days=-20, hours=2))
    if case_id == "m09":
        return _rejected_request(intake + timedelta(days=-120, hours=2))
    if case_id == "m12":
        (ticket,) = [p for p in sample_docs().proposals if p.file_name == "d01.txt"]
        at = ticket.created_at + timedelta(days=1)
        approved = docs.DecisionRow(101, ticket.id, "approve", at)
        return docs.DocsRows([], [], [approved], [])
    return docs.DocsRows()


def _docs(case_id: str, intake: datetime, until: datetime) -> docs.DocsRows:
    a, b = sample_docs(), _more_docs(case_id, intake)
    return docs.DocsRows(
        [d for d in a.documents if d.read_at <= until],
        [p for p in a.proposals + b.proposals if p.created_at <= until],
        [d for d in a.decisions + b.decisions if d.decided_at <= until],
        [r for r in a.releases if r.released_at <= until],
    )


def _plant(case_id: str, intake: datetime) -> SamplePlant:
    """The sample has no retired finding. For m06 both the assessment and its retirement are made up."""
    plant = sample_plant()
    if case_id != "m06":
        return plant
    known = next(c for c in plant.cve_rows if c.kev_added)
    run = max(a.run_id for a in plant.analysis_rows) + 1
    number = 900_000
    return replace(
        plant,
        analysis_rows=[
            *plant.analysis_rows,
            analysis(
                number,
                run,
                cve_id=known.cve_id,
                host_id="mes-01",
                final_priority="P1",
                rule_priority="P1",
                rule_reason="CVE is in CISA KEV (known exploited)",
                recommended_action="Install the vendor's update.",
                created_at=intake - timedelta(days=9),
            ),
        ],
        event_rows=[
            *plant.event_rows,
            event(
                number,
                "retired",
                "the software is no longer installed",
                run_id=run + 1,
                cve_id=known.cve_id,
                host_id="mes-01",
                created_at=intake - timedelta(days=4),
            ),
        ],
    )


def memory_of(case_id: str) -> MemoryStore:
    intake = intake_time(CASES[case_id].text)
    synced = intake.replace(hour=7, minute=5)
    rows, plant_rows = _docs(case_id, intake, synced), _plant(case_id, intake)

    @contextmanager
    def plant() -> Any:
        yield plant_rows

    store = MemoryStore()
    assert sync(store, synced, docs=lambda: rows, cve=plant).exit_code == 0
    return store


def answer_of(case_id: str) -> dict[str, Any] | None:
    """The line of one case, or None if the triage asks nothing about this document."""
    case = CASES[case_id]
    intake = intake_time(case.text)
    found: dict[str, Any] = {}

    def memory(asked: Question) -> dict[str, Any] | NotAsked:
        given = asked.arguments()
        briefing = Briefing.create(
            given["asset_ids"],
            given.get("supplier"),
            given.get("cve_ids", ()),
            times.with_zone(given["from"]) if "from" in given else None,
            times.with_zone(given["to"]) if "to" in given else None,
        )
        asker = Asker(memory_of(case_id), SUPPLIERS, intake)
        answer = json.loads(as_json(asker.briefing(briefing)))
        found.update({"case_id": case_id, "question": given, "answer": answer})
        return answer

    build_graph(
        to_document(case_id, case.text),
        proposal_id=None,
        run_id=0,
        trace_id=None,
        intake=intake,
        store=None,
        bot=None,
        reader=FakeReader({case.text: ALL_ANSWERS[case_id]}),
        inventory=INVENTORY,
        findings=fixture_findings,
        memory=memory,
    ).invoke({})
    return found or None


def lines() -> str:
    rows = filter(None, map(answer_of, CASES))
    return "".join(
        json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in rows
    )


def main() -> int:
    with redirect_stderr(io.StringIO()):  # the log lines of the syncs
        text = lines()
    MEMORY_ANSWERS_FILE.write_text(text, encoding="utf-8")
    print(f"{MEMORY_ANSWERS_FILE.name}: {len(text.splitlines())} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
