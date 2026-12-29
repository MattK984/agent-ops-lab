"""What the two programs read and write: Postgres in use (db.py), memory in tests.

The worker proposes, the review page decides. In Postgres each has its own role, and neither can do the
other's part."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass, fields
from datetime import datetime
from typing import Any, Protocol

from intake.documents import Document, Refused
from intake.text import collapse

APPROVE, REJECT, TAKE_OVER = "approve", "reject", "take_over"


def proposal_hash(
    document_sha256: str, facts: dict[str, Any], next_step: str, draft: str | None
) -> str:
    """SHA-256 over canonical JSON: sorted keys, no extra whitespace, UTF-8."""
    content = {
        "document": document_sha256,
        "facts": facts,
        "next_step": next_step,
        "draft": draft,
    }
    text = json.dumps(
        content, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(text.encode()).hexdigest()


def passages(field: dict[str, Any]) -> list[tuple[str, str]]:
    """The passages of one stored field, each with its label, for the page and the audit. A label is only needed
    for two different ones. A field stored by an earlier version has no `date_quote`."""
    quote, date_quote = field["quote"], field.get("date_quote")
    if quote and date_quote and collapse(quote) != collapse(date_quote):
        return [("date", date_quote), ("time", quote)]
    return [("", quote)] if quote else []


@dataclass(frozen=True)
class NewProposal:
    document: Document
    created_at: datetime  # real time
    clock: datetime  # what the rules took as "now"
    answer: Any  # as it came, for the audit only
    source: str | None  # who wrote the answer; None without one
    guard_result: str
    guard_reasons: list[str]
    facts: dict[str, Any]  # everything the page shows apart from step and draft
    next_step: str
    draft: str | None  # None for by_hand
    hash: str
    prompt_version: str | None = None  # this, tokens and trace come with a model
    input_tokens: int | None = None
    output_tokens: int | None = None
    trace_id: str | None = None


@dataclass(frozen=True)
class Decision:
    proposal_id: int
    proposal_hash: str
    verdict: str
    decided_by: str
    reason: str | None
    decided_at: datetime


@dataclass(frozen=True)
class Proposal:
    """What the page reads. The answer is left out on purpose: a rejected one is never shown."""

    id: int
    document_sha256: str
    document_name: str
    document_text: str
    created_at: datetime
    clock: datetime
    source: str | None
    guard_result: str
    facts: dict[str, Any]
    next_step: str
    draft: str | None
    hash: str
    decision: Decision | None = None
    released_at: datetime | None = None

    @property
    def intact(self) -> bool:
        """The stored parts still give the stored hash."""
        return self.hash == proposal_hash(
            self.document_sha256, self.facts, self.next_step, self.draft
        )


@dataclass(frozen=True)
class RefusedDecision:
    proposal_id: int | None  # None: there is no such proposal
    verdict: str
    decided_by: str
    problem: str
    created_at: datetime


@dataclass(frozen=True)
class RefusedRow:
    name: str
    reason: str
    seen_at: datetime


@dataclass(frozen=True)
class History:
    proposal: Proposal
    answer: Any
    guard_reasons: list[str]
    prompt_version: str | None
    input_tokens: int | None
    output_tokens: int | None
    trace_id: str | None
    refused_decisions: list[RefusedDecision]


@dataclass(frozen=True)
class Measured:
    """What the report counts of one proposal."""

    next_step: str
    guard_result: str
    source: str | None
    input_tokens: int | None
    output_tokens: int | None
    created_at: datetime
    verdict: str | None  # None: open
    decided_at: datetime | None


class WorkerStore(Protocol):
    def known(self, hashes: list[str]) -> set[str]: ...
    def save_refused(self, refused: list[Refused], now: datetime) -> None: ...
    def save_proposal(self, p: NewProposal) -> int: ...
    def open_since(self) -> list[datetime]: ...
    def history(self, proposal_id: int) -> History | None: ...
    def measured(self) -> list[Measured]: ...


class ReviewStore(Protocol):
    def proposals(self) -> list[Proposal]: ...
    def refused_files(self) -> list[RefusedRow]: ...
    def proposal(self, proposal_id: int) -> Proposal | None: ...
    def save_decision(self, d: Decision) -> bool: ...
    def save_refused_decision(self, r: RefusedDecision) -> None: ...


class MemoryStore:
    """Both stores in memory, for tests and sample pages; the same rules as in Postgres."""

    def __init__(self) -> None:
        self.stored: dict[int, NewProposal] = {}
        self.refused: list[RefusedRow] = []
        self.decisions: dict[int, Decision] = {}
        self.releases: dict[int, datetime] = {}
        self.events: list[RefusedDecision] = []

    # ---------------------------------------------------- worker

    def known(self, hashes: list[str]) -> set[str]:
        return {p.document.sha256 for p in self.stored.values()} & set(hashes)

    def save_refused(self, refused: list[Refused], now: datetime) -> None:
        stored = {(r.name, r.reason) for r in self.refused}
        for r in refused:
            if (r.name, r.reason) not in stored:
                self.refused.append(RefusedRow(r.name, r.reason, now))

    def save_proposal(self, p: NewProposal) -> int:
        assert not self.known([p.document.sha256])
        proposal_id = len(self.stored) + 1
        self.stored[proposal_id] = p
        return proposal_id

    def open_since(self) -> list[datetime]:
        return [p.created_at for i, p in self.stored.items() if i not in self.decisions]

    def history(self, proposal_id: int) -> History | None:
        shown = self.proposal(proposal_id)
        if shown is None:
            return None
        p = self.stored[proposal_id]
        return History(
            shown,
            p.answer,
            p.guard_reasons,
            p.prompt_version,
            p.input_tokens,
            p.output_tokens,
            p.trace_id,
            [e for e in self.events if e.proposal_id == proposal_id],
        )

    def measured(self) -> list[Measured]:
        out = []
        for i, p in self.stored.items():
            d = self.decisions.get(i)
            out.append(
                Measured(
                    p.next_step,
                    p.guard_result,
                    p.source,
                    p.input_tokens,
                    p.output_tokens,
                    p.created_at,
                    d.verdict if d else None,
                    d.decided_at if d else None,
                )
            )
        return out

    # ---------------------------------------------------- review page

    def proposals(self) -> list[Proposal]:
        found: Iterable[Proposal | None] = map(self.proposal, self.stored)
        return [p for p in found if p is not None]

    def refused_files(self) -> list[RefusedRow]:
        return list(self.refused)

    def proposal(self, proposal_id: int) -> Proposal | None:
        p = self.stored.get(proposal_id)
        if p is None:
            return None
        same = {f.name for f in fields(Proposal)} & {f.name for f in fields(p)}
        return Proposal(
            id=proposal_id,
            document_sha256=p.document.sha256,
            document_name=p.document.name,
            document_text=p.document.text,
            decision=self.decisions.get(proposal_id),
            released_at=self.releases.get(proposal_id),
            **{name: getattr(p, name) for name in same},
        )

    def save_decision(self, d: Decision) -> bool:
        if d.proposal_id in self.decisions:
            return False
        assert self.stored[d.proposal_id].hash == d.proposal_hash
        self.decisions[d.proposal_id] = d
        if d.verdict == APPROVE:
            self.releases[d.proposal_id] = d.decided_at
        return True

    def save_refused_decision(self, r: RefusedDecision) -> None:
        self.events.append(r)
