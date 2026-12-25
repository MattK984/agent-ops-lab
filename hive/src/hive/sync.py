"""The daily sync (PROJ-16): read the inventory and the three databases, store what is new.

    python -m hive.sync            # or: ops/run-job.sh hive-sync-daily --force
    python -m hive.sync --dry-run  # counts per source and predicate; writes nothing

    inventory -> documents -> CVE -> news -> consistency check (inside the CVE step)

No model. The sources are only read, each in one snapshot; the facts of one source are stored in one
transaction. A source that does not answer does not stop the others.

Exit codes: 0 done · 1 refused to start, a source failed, or the consistency check failed."""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, TextIO

from hive.facts import (
    CVE,
    DOCS,
    HAS_PROPERTIES,
    INVENTORY,
    NEWS,
    NEWS_ITEM,
    SYSTEMS,
    Entity,
    Fact,
)
from hive.log import log
from hive.memory import FAILED, OK, MemoryStore, Pair, Store
from hive.sources import cve, docs, inventory, news
from hive.suppliers import Suppliers

NOT_RUN, PASSED = "not run", "passed"
DEFAULT_INVENTORY = "/app/inventory/plant-estate.yaml"
PAIRS_NAMED = 10


class Plant(Protocol):
    """The plant database, all in one snapshot."""

    def analyses(self) -> list[cve.AnalysisRow]: ...
    def events(self) -> list[cve.EventRow]: ...
    def cves(self, ids: set[str]) -> list[cve.CveRow]: ...
    def current_findings(self) -> dict[Pair, tuple[str, str]]: ...


@dataclass(frozen=True)
class Sources:
    """How to read each source. A call may fail; that is one source down."""

    inventory: Callable[[], list[dict[str, Any]]]
    docs: Callable[[], docs.DocsRows]
    cve: Callable[[], AbstractContextManager[Plant]]
    news: Callable[[], list[news.ItemRow]]


@dataclass
class Loaded:
    """What happened to one source."""

    ok: bool = False
    read: Counter[str] = field(default_factory=Counter)  # per predicate
    new: Counter[str] = field(default_factory=Counter)
    error: str | None = None

    def as_json(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "read": self.read.total(),
            "new": self.new.total(),
            "error": self.error,
        }


@dataclass
class Result:
    sources: dict[str, Loaded] = field(
        default_factory=lambda: {s: Loaded() for s in SYSTEMS}
    )
    consistency: str = NOT_RUN
    differences: list[str] = field(default_factory=list)

    @property
    def error(self) -> str | None:
        """Kept in hive.runs: which source, what kind of error, which pairs. Never a row's content."""
        parts = [f"{s}: {r.error}" for s, r in self.sources.items() if r.error]
        if self.differences:
            shown = "; ".join(self.differences[:PAIRS_NAMED])
            parts.append(
                f"consistency check: {len(self.differences)} pairs differ: {shown}"
            )
        return " | ".join(parts) or None

    @property
    def exit_code(self) -> int:
        return 0 if all(r.ok for r in self.sources.values()) else 1


def overwritten_in_place(f: Fact) -> bool:
    """These two sources overwrite their rows, and their time moves even if nothing changed."""
    return f.predicate == HAS_PROPERTIES and (
        f.source_system == INVENTORY or f.source_ref.startswith("cve.cves#")
    )


def _changed(store: Store, facts: list[Fact]) -> list[Fact]:
    stored = store.newest_rows([f.source_ref for f in facts if overwritten_in_place(f)])
    return [
        f
        for f in facts
        if not overwritten_in_place(f)
        or f.source_ref not in stored
        or stored[f.source_ref].content != f.content
    ]


def differences(
    memory: dict[Pair, tuple[str, str]], source: dict[Pair, tuple[str, str]]
) -> list[str]:
    def shown(state: tuple[str, str] | None) -> str:
        return " ".join(state) if state else "missing"

    return [
        f"{pair[0]} on {pair[1]}: memory {shown(memory.get(pair))}, "
        f"source {shown(source.get(pair))}"
        for pair in sorted(memory.keys() | source.keys())
        if memory.get(pair) != source.get(pair)
    ]


def _describe(exc: Exception) -> str:
    """For the log. The text of other errors can contain a row."""
    import psycopg

    harmless = (psycopg.OperationalError, psycopg.ProgrammingError, OSError)
    name = type(exc).__name__
    return f"{name}: {exc}"[:300] if isinstance(exc, harmless) else name


def run_sync(
    store: Store,
    sources: Sources,
    suppliers: Suppliers,
    clock: Callable[[], datetime],
) -> Result:
    now = clock()
    result = Result()
    run_id = store.start_run(now)

    def save(
        system: str, facts: list[Fact], names: dict[Entity, str] | None = None
    ) -> None:
        loaded = result.sources[system]
        new = store.save(_changed(store, facts), names or {}, now)
        loaded.read.update(f.predicate for f in facts)
        loaded.new.update(f.predicate for f in new)

    def load_inventory() -> None:
        save(INVENTORY, inventory.facts(sources.inventory(), now))

    def load_docs() -> None:
        found = docs.facts(sources.docs(), suppliers)
        save(DOCS, found.facts, found.names)
        for name in found.unmatched:
            log(f"supplier not in suppliers.yaml: {name}")

    def load_cve() -> None:
        with sources.cve() as plant:
            analyses = plant.analyses()
            facts = [cve.assessment(r) for r in analyses]
            facts += [f for r in analyses if (f := cve.priority_reason(r))]
            facts += [cve.event(r) for r in plant.events()]
            named = store.known_cves() | {f.subject.key for f in facts}
            facts += [cve.properties(r) for r in plant.cves(named)]
            save(CVE, facts)
            in_memory = {
                pair: (f.priority, f.status) for pair, f in store.findings().items()
            }
            result.differences = differences(in_memory, plant.current_findings())
        result.consistency = FAILED if result.differences else PASSED

    def load_news() -> None:
        items = sources.news()
        names = {Entity(NEWS_ITEM, str(i.id)): i.title for i in items}
        save(NEWS, news.facts(items, store.known_cves()), names)

    steps = {
        INVENTORY: load_inventory,
        DOCS: load_docs,
        CVE: load_cve,
        NEWS: load_news,
    }
    status = FAILED
    try:
        for system in SYSTEMS:
            loaded = result.sources[system]
            try:
                steps[system]()
            except Exception as exc:  # noqa: BLE001 - one source must not stop the others
                loaded.error = type(exc).__name__
                log(f"source={system} failed: {_describe(exc)}")
                continue
            # facts of a failed check stay, but the source does not count as loaded
            loaded.ok = system != CVE or result.consistency == PASSED
            log(f"source={system} read={loaded.read.total()} new={loaded.new.total()}")
        status = OK if result.exit_code == 0 else FAILED
    finally:
        store.finish_run(
            run_id,
            clock(),
            status,
            {s: r.as_json() for s, r in result.sources.items()},
            result.consistency,
            result.error,
        )
    log(f"status={status} consistency={result.consistency}")
    if result.error:
        log(result.error)
    return result


def print_counts(result: Result, out: TextIO) -> None:
    print("Dry run: nothing is written.\n", file=out)
    print("| Source | Predicate | Read | New |\n|---|---|---|---|", file=out)
    for system, loaded in result.sources.items():
        if loaded.error:
            print(f"| {system} | failed: {loaded.error} | | |", file=out)
        for predicate, count in sorted(loaded.read.items()):
            print(
                f"| {system} | {predicate} | {count} | {loaded.new[predicate]} |",
                file=out,
            )
    print(f"\nConsistency check: {result.consistency}", file=out)
    for line in result.differences[:PAIRS_NAMED]:
        print(f"- {line}", file=out)


def main(argv: list[str] | None = None) -> int:
    from hive import db

    parser = argparse.ArgumentParser(prog="python -m hive.sync")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print counts per source and predicate; write nothing",
    )
    args = parser.parse_args(argv)
    suppliers = Suppliers.from_env()
    path = Path(os.getenv("CVE_INVENTORY") or DEFAULT_INVENTORY)
    with db.connect_writer(read_only=args.dry_run) as conn, db.SourceReader() as read:
        stored = db.PostgresStore(conn)
        store: Store = MemoryStore(stored.all_facts()) if args.dry_run else stored
        sources = Sources(
            lambda: inventory.read(path),
            lambda: read.rows(DOCS, docs.read),
            read.plant,
            lambda: read.rows(NEWS, news.read),
        )
        result = run_sync(store, sources, suppliers, lambda: datetime.now(UTC))
    if args.dry_run:
        print_counts(result, sys.stdout)
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
