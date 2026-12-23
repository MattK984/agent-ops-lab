"""What the two programs read and write. Postgres in production (db.py), memory in tests, and a dry-run
store that reads another store and keeps every write in memory.

`AgentStore` proposes, `ApproverStore` decides. In Postgres each has its own role; neither can do the
other's part."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any, Protocol

from doc_triage.intake import Document, Refused

APPROVE, REJECT = "approve", "reject"
TAP_REFUSED, REJECT_REASON = "tap_refused", "reject_reason"
DRAFT_SENT, MESSAGE_EDITED, EDIT_GIVEN_UP = (
    "draft_sent",
    "message_edited",
    "edit_given_up",
)


def proposal_hash(
    document_sha256: str, facts: dict[str, Any], next_step: str, draft: str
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


@dataclass(frozen=True)
class Proposal:
    id: int
    document: Document
    created_at: datetime  # the intake time
    model: str
    prompt_version: str
    answer: dict[str, Any] | None
    guard_result: str
    reasons: list[str]
    facts: dict[str, Any]
    next_step: str
    rule: str
    draft: str
    hash: str
    input_tokens: int
    output_tokens: int
    trace_id: str | None


@dataclass(frozen=True)
class Outgoing:
    """An unsent message with everything needed to send it, without a model call."""

    id: int
    proposal_id: int
    created_at: datetime
    message: str
    document_name: str
    document_text: str
    draft: str
    next_step: str
    hash: str


@dataclass(frozen=True)
class Reviewed:
    """What the approver reads of a proposal."""

    id: int
    created_at: datetime
    document_sha256: str
    facts: dict[str, Any]
    next_step: str
    draft: str
    hash: str
    message: str

    @property
    def intact(self) -> bool:
        """The stored parts still give the stored hash."""
        return self.hash == proposal_hash(
            self.document_sha256, self.facts, self.next_step, self.draft
        )


@dataclass(frozen=True)
class DecisionRow:
    proposal_id: int
    proposal_hash: str
    verdict: str  # approve | reject
    telegram_user_id: int
    message_id: int
    update_id: int
    decided_at: datetime


@dataclass(frozen=True)
class EventRow:
    kind: str
    created_at: datetime
    proposal_id: int | None = None
    detail: dict[str, Any] | None = None
    update_id: int | None = None


@dataclass(frozen=True)
class OpenWork:
    """A decision whose follow-up is not finished."""

    decision: DecisionRow
    proposal: Reviewed
    send_draft: bool
    edit_message: bool


class AgentStore(Protocol):
    def known(self, hashes: list[str]) -> set[str]: ...
    def start_run(self, now: datetime, refused: list[Refused]) -> int: ...
    def finish_run(
        self, run_id: int, status: str, now: datetime, error: str | None = None
    ) -> None: ...
    def next_proposal_id(self) -> int: ...
    def save_proposal(self, run_id: int, p: Proposal, message: str) -> None: ...
    def pending(self) -> list[Outgoing]: ...
    def record_send(
        self,
        notification_id: int,
        now: datetime,
        *,
        message_id: int | None = None,
        error: str | None = None,
        give_up: bool = False,
    ) -> None: ...


class ApproverStore(Protocol):
    def seen(self, update_id: int) -> bool: ...
    def proposal(self, proposal_id: int) -> Reviewed | None: ...
    def decision(self, proposal_id: int) -> DecisionRow | None: ...
    def save_decision(self, d: DecisionRow) -> bool: ...
    def add_event(self, e: EventRow) -> bool: ...
    def rejection_of(self, message_id: int) -> DecisionRow | None: ...
    def open_work(self) -> list[OpenWork]: ...


class MemoryStore:
    """In-memory store for offline tests; the same rules as the Postgres one."""

    def __init__(self) -> None:
        self.runs: list[dict[str, Any]] = []
        self.proposals: dict[int, Proposal] = {}
        self.notifications: list[dict[str, Any]] = []
        self.decisions: dict[int, DecisionRow] = {}
        self.releases: list[tuple[int, str, datetime]] = []
        self.events: list[EventRow] = []
        self._last_id = 0

    # ---------------------------------------------------- triage job

    def known(self, hashes: list[str]) -> set[str]:
        return {p.document.sha256 for p in self.proposals.values()} & set(hashes)

    def start_run(self, now: datetime, refused: list[Refused]) -> int:
        self.runs.append(
            {
                "status": "running",
                "started_at": now,
                "refused": list(refused),
                "error": None,
            }
        )
        return len(self.runs)

    def finish_run(
        self, run_id: int, status: str, now: datetime, error: str | None = None
    ) -> None:
        self.runs[run_id - 1].update(status=status, finished_at=now, error=error)

    def next_proposal_id(self) -> int:
        self._last_id += 1
        return self._last_id

    def save_proposal(self, run_id: int, p: Proposal, message: str) -> None:
        assert p.document.sha256 not in self.known([p.document.sha256])
        self.proposals[p.id] = p
        self.notifications.append(
            {
                "id": len(self.notifications) + 1,
                "proposal_id": p.id,
                "message": message,
                "status": "pending",
                "attempts": 0,
                "last_error": None,
                "message_id": None,
                "created_at": p.created_at,
                "sent_at": None,
            }
        )

    def pending(self) -> list[Outgoing]:
        out = []
        for n in self.notifications:
            if n["status"] == "pending":
                p = self.proposals[n["proposal_id"]]
                out.append(
                    Outgoing(
                        n["id"],
                        p.id,
                        n["created_at"],
                        n["message"],
                        p.document.name,
                        p.document.text,
                        p.draft,
                        p.next_step,
                        p.hash,
                    )
                )
        return out

    def record_send(
        self,
        notification_id: int,
        now: datetime,
        *,
        message_id: int | None = None,
        error: str | None = None,
        give_up: bool = False,
    ) -> None:
        n = self.notifications[notification_id - 1]
        if n["status"] != "pending":
            return
        if give_up:
            n["status"] = "failed"
            return
        n["attempts"] += 1
        if message_id is not None:
            n.update(status="sent", message_id=message_id, sent_at=now)
        else:
            n["last_error"] = error

    # ---------------------------------------------------- approver

    def seen(self, update_id: int) -> bool:
        rows: Iterable[DecisionRow | EventRow] = [
            *self.decisions.values(),
            *self.events,
        ]
        return any(r.update_id == update_id for r in rows)

    def proposal(self, proposal_id: int) -> Reviewed | None:
        p = self.proposals.get(proposal_id)
        if p is None:
            return None
        (n,) = [n for n in self.notifications if n["proposal_id"] == proposal_id]
        return Reviewed(
            p.id,
            p.created_at,
            p.document.sha256,
            p.facts,
            p.next_step,
            p.draft,
            p.hash,
            n["message"],
        )

    def decision(self, proposal_id: int) -> DecisionRow | None:
        return self.decisions.get(proposal_id)

    def save_decision(self, d: DecisionRow) -> bool:
        if d.proposal_id in self.decisions or self.seen(d.update_id):
            return False
        assert self.proposals[d.proposal_id].hash == d.proposal_hash
        self.decisions[d.proposal_id] = d
        if d.verdict == APPROVE:
            self.releases.append((d.proposal_id, d.proposal_hash, d.decided_at))
        return True

    def add_event(self, e: EventRow) -> bool:
        if e.update_id is not None and self.seen(e.update_id):
            return False
        if e.kind != TAP_REFUSED and e.kind in self._kinds(e.proposal_id):
            return False
        self.events.append(replace(e, detail=e.detail or {}))
        return True

    def _kinds(self, proposal_id: int | None) -> set[str]:
        return {e.kind for e in self.events if e.proposal_id == proposal_id}

    def rejection_of(self, message_id: int) -> DecisionRow | None:
        for d in self.decisions.values():
            sent = [
                n["message_id"]
                for n in self.notifications
                if n["proposal_id"] == d.proposal_id
            ]
            if d.verdict == REJECT and message_id in (d.message_id, *sent):
                return d
        return None

    def open_work(self) -> list[OpenWork]:
        out = []
        for d in self.decisions.values():
            done = self._kinds(d.proposal_id)
            send = d.verdict == APPROVE and DRAFT_SENT not in done
            edit = not done & {MESSAGE_EDITED, EDIT_GIVEN_UP}
            p = self.proposal(d.proposal_id)
            if p is not None and (send or edit):
                out.append(OpenWork(d, p, send, edit))
        return out


class DryRunStore:
    """Reads which documents are known; nothing is written, not even in memory."""

    def __init__(self, store: AgentStore):
        self._store = store

    def known(self, hashes: list[str]) -> set[str]:
        return self._store.known(hashes)
