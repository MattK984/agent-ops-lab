"""What the two programs read and write. Postgres in production (db.py); memory for the sample, the tests
and the dry run, with the same rules as `hive.facts_as_of`."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from hive.facts import (
    ACCESS_GRANTED,
    ANALYSIS_APPROVED,
    APPROVED,
    ASSESSED_ON,
    CODE,
    CVE,
    DECIDED,
    FINDING_STATE,
    PERSON,
    SENT_BY,
    SOURCE,
    SYSTEMS,
    UNCONFIRMED,
    Entity,
    Fact,
    Known,
)
from hive.times import FOREVER

Pair = tuple[str, str]  # CVE id, asset id
OPEN, RETIRED = "open", "retired"
RUNNING, OK, FAILED = "running", "ok", "failed"


class Memory(Protocol):
    """What a question may do: read."""

    def about(self, entities: Iterable[Entity], as_of: datetime) -> list[Known]:
        """The newest facts known at that time that name one of the entities."""
        ...

    def newest_of(self, predicates: Iterable[str], as_of: datetime) -> list[Known]:
        """The newest facts of these kinds known at that time, whatever they are about."""
        ...

    def between(self, since: datetime, until: datetime) -> list[Known]:
        """Every fact recorded after `since`, up to `until`, oldest first."""
        ...

    def names(self, entities: Iterable[Entity]) -> dict[Entity, str]: ...

    def last_syncs(self) -> dict[str, datetime | None]:
        """Per source, the start of the last sync that loaded it."""
        ...


class Store(Protocol):
    """What the sync does."""

    def start_run(self, now: datetime) -> int: ...

    def finish_run(
        self,
        run_id: int,
        now: datetime,
        status: str,
        sources: dict[str, dict[str, Any]],
        consistency: str,
        error: str | None,
    ) -> None: ...

    def newest_rows(self, refs: list[str]) -> dict[str, Fact]:
        """The newest stored fact of each of these source rows."""
        ...

    def save(
        self, facts: list[Fact], names: dict[Entity, str], now: datetime
    ) -> list[Fact]:
        """Store what is new, all or nothing, and return it."""
        ...

    def known_cves(self) -> set[str]: ...

    def findings(self) -> dict[Pair, Finding]: ...


@dataclass(frozen=True)
class Finding:
    """The current state of a pair, from the newest facts."""

    assessment: Known
    retired_by: Known | None

    @property
    def pair(self) -> Pair:
        f = self.assessment.fact
        assert f.object is not None
        return f.subject.key, f.object.key

    @property
    def priority(self) -> str:
        return self.assessment.fact.value["final_priority"]

    @property
    def status(self) -> str:
        return RETIRED if self.retired_by else OPEN


def findings(newest: Iterable[Known]) -> dict[Pair, Finding]:
    """Open or retired, as in cve.findings_as_of: retired if the newest state is `retired` and comes from
    a later run than the newest analysis."""
    assessed: dict[Pair, Known] = {}
    states: dict[Pair, Known] = {}
    for k in newest:
        f = k.fact
        if f.object and f.predicate in (ASSESSED_ON, FINDING_STATE):
            target = assessed if f.predicate == ASSESSED_ON else states
            target[f.subject.key, f.object.key] = k
    out = {}
    for pair, k in assessed.items():
        state = states.get(pair)
        gone = (
            state is not None
            and state.fact.value["state"] == RETIRED
            and state.fact.value["run_id"] > k.fact.value["run_id"]
        )
        out[pair] = Finding(k, state if gone else None)
    return out


def _slot(f: Fact) -> tuple[Any, ...]:
    """Of all facts with the same slot only the newest one counts (db/hive/001_schema.sql)."""
    if f.predicate == SENT_BY:
        return f.predicate, f.subject
    if f.predicate == ACCESS_GRANTED:
        return f.predicate, f.source_ref, f.object
    return f.predicate, f.subject, f.object


def _age(k: Known) -> tuple[datetime, int, int]:
    return k.fact.known_at, k.fact.ref_number, k.id


def _approved_refs(facts: Iterable[Fact]) -> set[str]:
    out = set()
    for f in facts:
        if f.predicate == ANALYSIS_APPROVED:
            out.add(f"cve.analyses#{f.value['analysis_id']}")
        elif f.predicate == DECIDED and f.value["decision"] == "approve":
            out.add(f"docs.proposals#{f.value['proposal_id']}")
    return out


def _tier(f: Fact, approved: set[str]) -> str:
    if f.origin == PERSON:
        return APPROVED
    if f.origin == CODE and f.predicate != ASSESSED_ON:
        return SOURCE
    # a release exists only for an approved proposal
    if f.predicate == ACCESS_GRANTED or f.source_ref in approved:
        return APPROVED
    return SOURCE if f.origin == CODE else UNCONFIRMED


class MemoryStore:
    """In memory: `Memory` and `Store` in one."""

    def __init__(self, stored: Iterable[tuple[int, Fact]] = ()) -> None:
        self.rows: dict[int, Fact] = dict(stored)
        self.entities: dict[Entity, str] = {}
        self.runs: list[dict[str, Any]] = []
        self._last_id = max(self.rows, default=0)
        self._keys = {self._key(f) for f in self.rows.values()}

    @staticmethod
    def _key(f: Fact) -> tuple[str, str, str]:
        return f.source_system, f.source_ref, f.content_hash

    # ---------------------------------------------------- questions

    def _known(self, as_of: datetime) -> list[Known]:
        rows = [(i, f) for i, f in self.rows.items() if f.known_at <= as_of]
        approved = _approved_refs(f for _, f in rows)
        return [Known(i, f, _tier(f, approved)) for i, f in rows]

    def newest(self, as_of: datetime) -> list[Known]:
        best: dict[tuple[Any, ...], Known] = {}
        for k in self._known(as_of):
            slot = _slot(k.fact)
            if slot not in best or _age(k) > _age(best[slot]):
                best[slot] = k
        return list(best.values())

    def about(self, entities: Iterable[Entity], as_of: datetime) -> list[Known]:
        wanted = set(entities)
        return [
            k for k in self.newest(as_of) if {k.fact.subject, k.fact.object} & wanted
        ]

    def newest_of(self, predicates: Iterable[str], as_of: datetime) -> list[Known]:
        wanted = set(predicates)
        return [k for k in self.newest(as_of) if k.fact.predicate in wanted]

    def between(self, since: datetime, until: datetime) -> list[Known]:
        rows = [k for k in self._known(until) if k.fact.known_at > since]
        return sorted(rows, key=lambda k: (k.fact.known_at, k.id))

    def names(self, entities: Iterable[Entity]) -> dict[Entity, str]:
        return {e: self.entities[e] for e in entities if e in self.entities}

    def last_syncs(self) -> dict[str, datetime | None]:
        out: dict[str, datetime | None] = dict.fromkeys(SYSTEMS)
        for run in self.runs:
            for system, result in run["sources"].items():
                if result["ok"]:
                    out[system] = run["started_at"]
        return out

    # ---------------------------------------------------- sync

    def start_run(self, now: datetime) -> int:
        self.runs.append({"started_at": now, "status": RUNNING, "sources": {}})
        return len(self.runs)

    def finish_run(
        self,
        run_id: int,
        now: datetime,
        status: str,
        sources: dict[str, dict[str, Any]],
        consistency: str,
        error: str | None,
    ) -> None:
        self.runs[run_id - 1].update(
            finished_at=now,
            status=status,
            sources=sources,
            consistency=consistency,
            error=error,
        )

    def newest_rows(self, refs: list[str]) -> dict[str, Fact]:
        wanted = set(refs)
        rows = [
            (f.known_at, i, f) for i, f in self.rows.items() if f.source_ref in wanted
        ]
        return {f.source_ref: f for _, _, f in sorted(rows, key=lambda r: r[:2])}

    def save(
        self, facts: list[Fact], names: dict[Entity, str], now: datetime
    ) -> list[Fact]:
        new = []
        for f in facts:
            if (key := self._key(f)) not in self._keys:
                self._keys.add(key)
                self._last_id += 1
                self.rows[self._last_id] = f
                new.append(f)
                for e in (f.subject, f.object):
                    if e:
                        self.entities.setdefault(e, names.get(e, e.key))
        return new

    def known_cves(self) -> set[str]:
        named = {e for f in self.rows.values() for e in (f.subject, f.object) if e}
        return {e.key for e in named if e.kind == CVE}

    def findings(self) -> dict[Pair, Finding]:
        return findings(self.newest(FOREVER))
