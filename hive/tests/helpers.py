"""Small rows for tests that need something the committed sample does not have. All made up."""

from __future__ import annotations

import io
import json
import shlex
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from sample_hive import NOW, SUPPLIERS, SamplePlant

from hive import ask
from hive.facts import Fact
from hive.memory import MemoryStore
from hive.sources import cve, docs, news
from hive.sync import Result, Sources, run_sync

SHA = "a" * 64


def utc(*parts: int) -> datetime:
    return datetime(*parts, tzinfo=UTC)  # type: ignore[arg-type,misc]


def analysis(id: int, run_id: int, **changed: Any) -> cve.AnalysisRow:
    row: dict[str, Any] = {
        "cve_id": "CVE-2026-1001",
        "host_id": "asset-1",
        "final_priority": "P2",
        "rule_priority": "P2",
        "guard_result": "passed",
        "needs_review": False,
        "recommended_action": "Block port 502.",
        "model": "anthropic:claude-haiku-5-5",
        "created_at": utc(2027, 1, 10, 6, id % 60),
        "route": "llm",
        "deferred": False,
        "rule_reason": "CVSS 7.5 >= 7.0",
        "guard_reasons": ["agrees with rule floor"],
    }
    return cve.AnalysisRow(id=id, run_id=run_id, **(row | changed))


def event(id: int, name: str, reason: str, **changed: Any) -> cve.EventRow:
    row: dict[str, Any] = {
        "run_id": None,
        "cve_id": "CVE-2026-1001",
        "host_id": "asset-1",
        "actor": None,
        "valid_until": None,
        "created_at": utc(2027, 1, 11, 6, id % 60),
        "risk": None,
        "options": None,
        "note": None,
        "synthetic": False,
        "analysis_id": None,
    }
    return cve.EventRow(id=id, event=name, reason=reason, **(row | changed))


def cve_row(cvss: float | None = 7.5, **changed: Any) -> cve.CveRow:
    row: dict[str, Any] = {
        "cve_id": "CVE-2026-1001",
        "severity": "HIGH",
        "kev_added": None,
        "updated_at": utc(2027, 1, 10, 5),
    }
    return cve.CveRow(cvss=cvss, **(row | changed))


def proposal(id: int, **changed: Any) -> docs.ProposalRow:
    row: dict[str, Any] = {
        "sha256": f"{id:064x}",
        "file_name": f"doc-{id}.txt",
        "guard_result": "passed",
        "next_step": "ticket",
        "rule": "an asset of the plant is named",
        "created_at": utc(2027, 1, 12, 7, id % 60),
        "doc_type": "advisory",
        "sender": "Lindtal Remote Services",
        "assets": ["asset-1"],
    }
    return docs.ProposalRow(id=id, **(row | changed))


def grant(id: int, start: str, end: str, **changed: Any) -> docs.ProposalRow:
    row: dict[str, Any] = {
        "doc_type": "access_request",
        "next_step": "grant",
        "sender": None,
        "company": "Lindtal Remote Services",
        "person": "Erik Muster",
        "start": start,
        "end": end,
    }
    return proposal(id, **(row | changed))


def item(id: int = 1, **changed: Any) -> news.ItemRow:
    row: dict[str, Any] = {
        "source": "feed",
        "title": "A made-up title",
        "url": "https://news.example/1",
        "published_at": utc(2027, 1, 13, 8),
        "cves": [],
        "first_seen_at": utc(2027, 1, 14, 5),
    }
    return news.ItemRow(id=id, **(row | changed))


class World:
    """Four sources that a test can change between two syncs. A source set to an exception is down."""

    def __init__(self) -> None:
        self.store = MemoryStore()
        self.suppliers = SUPPLIERS
        self.hosts: Any = []
        self.docs: Any = docs.DocsRows()
        self.analyses: list[cve.AnalysisRow] = []
        self.events: list[cve.EventRow] = []
        self.cves: list[cve.CveRow] = []
        self.plant_down: Exception | None = None
        self.news: Any = []

    def sync(self, now: datetime = NOW) -> Result:
        @contextmanager
        def plant() -> Iterator[SamplePlant]:
            if self.plant_down:
                raise self.plant_down
            yield SamplePlant(self.analyses, self.events, self.cves)

        def value(name: str) -> Any:
            found = getattr(self, name)
            if isinstance(found, Exception):
                raise found
            return found

        sources = Sources(
            lambda: value("hosts"), lambda: value("docs"), plant, lambda: value("news")
        )
        return run_sync(self.store, sources, self.suppliers, lambda: now)

    @property
    def facts(self) -> list[Fact]:
        return list(self.store.rows.values())

    def of(self, predicate: str) -> list[Fact]:
        return [f for f in self.facts if f.predicate == predicate]

    def ask(self, question: str, now: datetime = NOW) -> str:
        return run_ask(self.store, question, now)[1]

    def data(self, question: str, now: datetime = NOW) -> Any:
        return json.loads(run_ask(self.store, question + " --json", now)[1])


def run_ask(memory: Any, question: str, now: datetime = NOW) -> tuple[int, str]:
    out = io.StringIO()
    code = ask.main(shlex.split(question), memory, SUPPLIERS, now, out)
    return code, out.getvalue()
