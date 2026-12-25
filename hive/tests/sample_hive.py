"""A shared memory without a database, from committed data only. Also a script:

    uv run python tests/sample_hive.py                       # the ten questions of the spec (Appendix B)
    uv run python tests/sample_hive.py asset ra-gw-01        # your own question, as `python -m hive.ask`
    uv run python tests/sample_hive.py changes --since 2027-01-18T00:00+01:00 --json

Data: the dashboard's sample (a real agent run on the fictional plant plus two made-up decisions), the 16
made-up documents of the document triage with a careful reader's answers, one approval (d07), one rejection
(d11) and two made-up news items. The clock is fixed."""

from __future__ import annotations

import io
import json
import os
import shlex
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager, redirect_stderr
from dataclasses import dataclass, replace
from datetime import date, datetime
from functools import cache
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
if __name__ == "__main__":
    sys.path[:0] = [str(HERE), str(REPO / "agents" / "doc_triage" / "tests")]
    os.environ["LANGSMITH_TRACING"] = "false"

from doc_triage.run import run_triage
from doc_triage.store import APPROVE, REJECT
from doc_triage.store import DecisionRow as Tap
from doc_triage.store import MemoryStore as DocsStore
from sample_documents import sample_reader
from support import (
    CASES,
    INVENTORY,
    Telegram,
    fill_inbox,
    fixture_findings,
    intake_time,
)

from hive import ask
from hive.memory import MemoryStore, Pair
from hive.sources import cve, docs, inventory, news
from hive.suppliers import Suppliers
from hive.sync import Result, Sources, run_sync
from hive.times import BERLIN

NOW = datetime(2027, 1, 20, 12, 0, tzinfo=BERLIN)
INVENTORY_FILE = REPO / "agents" / "cve_triage" / "inventory" / "plant-estate.yaml"
SEEDS = [REPO / "dashboard" / "seed" / f"{name}.jsonl" for name in ("plant", "demo")]
SUPPLIERS = Suppliers.load(HERE.parent / "suppliers.yaml")
TELEGRAM_USER_ID = 471147114711

QUESTIONS = (
    "asset ra-gw-01",
    "cve CVE-2024-39570",
    "supplier lindtal",
    "asset plc-press-01",
    "supplier tannau",
    "cve CVE-2025-22226 --as-of 2026-12-22T13:00Z",
    "cve CVE-2025-22226",
    "cve CVE-2026-144371",
    "asset fw-ot-01 --tier source,approved",
    "asset pump-99",
)


# ---------------------------------------------------------------- the CVE agent


@dataclass
class SamplePlant:
    """The rows of the plant database, in memory."""

    analysis_rows: list[cve.AnalysisRow]
    event_rows: list[cve.EventRow]
    cve_rows: list[cve.CveRow]

    def analyses(self) -> list[cve.AnalysisRow]:
        return self.analysis_rows

    def events(self) -> list[cve.EventRow]:
        return self.event_rows

    def cves(self, ids: set[str]) -> list[cve.CveRow]:
        return [r for r in self.cve_rows if r.cve_id in ids]

    def current_findings(self) -> dict[Pair, tuple[str, str]]:
        """What cve.current_findings says, written again from its SQL and not from the memory's code."""
        latest = {(a.cve_id, a.host_id): a for a in self.analysis_rows}
        states = [e for e in self.event_rows if e.event != "decision"]
        last = {(e.cve_id, e.host_id): e for e in states}
        out = {}
        for pair, a in latest.items():
            e = last.get(pair)
            retired = e and e.event == "retired" and (e.run_id or 0) > a.run_id
            out[pair] = (a.final_priority, "retired" if retired else "open")
        return out


def _at(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _day(value: str | None) -> date | None:
    return date.fromisoformat(value) if value else None


@cache
def seed_rows() -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for path in SEEDS:
        for text in path.read_text(encoding="utf-8").splitlines():
            if text.strip():
                row = json.loads(text)
                out.setdefault(row["t"], []).append(row["r"])
    return out


def _analysis(r: dict[str, Any]) -> cve.AnalysisRow:
    evidence = r["evidence"]
    fingerprint = evidence.get("fingerprint") or {}
    return cve.AnalysisRow(
        id=r["id"],
        run_id=r["run_id"],
        cve_id=r["cve_id"],
        host_id=r["host_id"],
        final_priority=r["final_priority"],
        rule_priority=r["rule_priority"],
        guard_result=r["guard_result"],
        needs_review=r["needs_review"],
        recommended_action=r["recommended_action"],
        model=r["model"],
        created_at=_at(r["created_at"]),
        route=evidence.get("route"),
        deferred=bool(fingerprint.get("deferred"))
        or evidence.get("model_error") is not None,
        rule_reason=evidence.get("rule_reason"),
        guard_reasons=evidence.get("guard_reasons"),
    )


def _event(r: dict[str, Any]) -> cve.EventRow:
    rationale = r.get("rationale") or {}
    return cve.EventRow(
        id=r["id"],
        run_id=r.get("run_id"),
        cve_id=r["cve_id"],
        host_id=r["host_id"],
        event=r["event"],
        reason=r["reason"],
        actor=r.get("actor"),
        valid_until=_day(r.get("valid_until")),
        created_at=_at(r["created_at"]),
        risk=rationale.get("risk"),
        options=rationale.get("options"),
        note=rationale.get("note"),
        synthetic=bool(rationale.get("synthetic")),
        analysis_id=rationale.get("analysis_id"),
    )


def sample_plant() -> SamplePlant:
    rows = seed_rows()
    return SamplePlant(
        sorted((_analysis(r) for r in rows["analyses"]), key=lambda a: a.id),
        [_event(r) for r in rows["finding_events"]],
        [
            cve.CveRow(
                r["cve_id"],
                r["cvss_score"],
                r["severity"],
                _day(r["kev_added"]),
                _at(r["updated_at"]),
            )
            for r in rows["cves"]
        ],
    )


# ---------------------------------------------------------------- the document triage


# Made up. Both lie after the document was read; d07 is approved before its session starts
TAPS = {
    "d07": (APPROVE, datetime(2027, 1, 18, 9, 30, tzinfo=BERLIN)),
    "d11": (REJECT, datetime(2027, 1, 18, 9, 40, tzinfo=BERLIN)),
}


def triaged(store: Any) -> Any:
    """The 16 documents through the real document triage, each read at 08:00 on its own date, and the two
    taps. The model and Telegram are fakes."""
    with tempfile.TemporaryDirectory() as folder:
        inbox = fill_inbox(
            Path(folder) / "inbox", {f"{c.id}.txt": c.text for c in CASES.values()}
        )
        code = run_triage(
            store,
            inbox,
            sample_reader(),
            INVENTORY,
            fixture_findings,
            Telegram().bot,
            lambda: NOW,
            intake_time=lambda d: intake_time(d.text),
        )
    assert code == 0
    return store


def tap(proposal_id: int, proposal_hash: str, case: str) -> Tap:
    verdict, at = TAPS[case]
    number = list(TAPS).index(case) + 1
    return Tap(proposal_id, proposal_hash, verdict, TELEGRAM_USER_ID, 100, number, at)


@cache
def sample_docs() -> docs.DocsRows:
    """The rows of the document database, picked as the SQL does."""
    store = triaged(DocsStore())
    ids = {p.document.name.removesuffix(".txt"): p.id for p in store.proposals.values()}
    for case in TAPS:
        proposal = store.proposals[ids[case]]
        assert store.save_decision(tap(proposal.id, proposal.hash, case))
    return docs_rows(store)


def docs_rows(store: Any) -> docs.DocsRows:
    """What the SQL would read from a document database with the content of this store."""
    proposals = []
    for p in store.proposals.values():
        values = {name: f["value"] for name, f in p.facts["fields"].items()}
        proposals.append(
            docs.ProposalRow(
                id=p.id,
                sha256=p.document.sha256,
                file_name=p.document.name,
                guard_result=p.guard_result,
                next_step=p.next_step,
                rule=p.rule,
                created_at=p.created_at,
                doc_type=p.facts["doc_type"],
                assets=[a["id"] for a in p.facts["assets"]],
                cves=p.facts["cves"],
                **{
                    n: values.get(n)
                    for n in ("sender", "company", "person", "start", "end")
                },
            )
        )
    return docs.DocsRows(
        proposals=proposals,
        decisions=[
            docs.DecisionRow(i, d.proposal_id, d.verdict, d.decided_at)
            for i, d in enumerate(store.decisions.values(), 1)
        ],
        releases=[
            docs.ReleaseRow(i, proposal_id, at)
            for i, (proposal_id, _, at) in enumerate(store.releases, 1)
        ],
    )


# ---------------------------------------------------------------- the news digest

NEWS_ITEMS = [
    news.ItemRow(
        1,
        "made-up-news",
        "Made-up news: remote access servers without VxLAN fix still found in plants",
        "https://news.example/remote-access-vxlan",
        datetime(2027, 1, 13, 9, 0, tzinfo=BERLIN),
        ["CVE-2024-39570"],
        datetime(2027, 1, 14, 5, 45, tzinfo=BERLIN),
    ),
    news.ItemRow(
        2,
        "made-up-news",
        "Made-up news: a machine builder tests language models for shift reports",
        "https://news.example/shift-reports",
        datetime(2027, 1, 14, 15, 0, tzinfo=BERLIN),
        [],
        datetime(2027, 1, 15, 5, 45, tzinfo=BERLIN),
    ),
]


# ---------------------------------------------------------------- the memory


def sample_sources(**changed: Any) -> Sources:
    """The committed data; a test replaces single sources by name with another way to read them."""

    @contextmanager
    def plant() -> Iterator[SamplePlant]:
        yield sample_plant()

    sources = Sources(
        lambda: inventory.read(INVENTORY_FILE), sample_docs, plant, lambda: NEWS_ITEMS
    )
    return replace(sources, **changed)


def sync(store: Any, now: datetime = NOW, **changed: Any) -> Result:
    return run_sync(store, sample_sources(**changed), SUPPLIERS, lambda: now)


def sample_memory() -> MemoryStore:
    store = MemoryStore()
    assert sync(store).exit_code == 0
    return store


def main(argv: list[str]) -> int:
    with redirect_stderr(io.StringIO()):  # the log lines of both jobs
        memory = sample_memory()
    if argv:
        return ask.main(argv, memory, SUPPLIERS, NOW)
    codes = []
    for number, question in enumerate(QUESTIONS, 1):
        print(f"===== {number}. ask {question}\n")
        codes.append(ask.main(shlex.split(question), memory, SUPPLIERS, NOW))
        print(f"\n(exit code {codes[-1]})\n")
    return 0 if codes == [0] * 9 + [ask.EXIT_NOT_FOUND] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
