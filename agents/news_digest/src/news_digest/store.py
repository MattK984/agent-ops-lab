"""What the two jobs read and write. Postgres in production (db.py), memory in tests, and a dry-run
store that reads another store and keeps every write in memory."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from news_digest.feeds import FeedItem
from news_digest.outbox import MemoryOutbox, Outbox

Week = tuple[int, int]  # ISO year and ISO week, Europe/Berlin


@dataclass(frozen=True)
class Item:
    """A stored feed item. Title and excerpt are third-party text."""

    id: int
    source: str
    title: str
    url: str
    published: datetime
    excerpt: str
    cves: tuple[str, ...]
    first_seen: datetime


@dataclass(frozen=True)
class FetchRow:
    source: str
    ok: bool
    http_status: int | None = None
    items_read: int = 0
    items_new: int = 0
    error_type: str | None = None


@dataclass(frozen=True)
class FetchHistory:
    recent_ok: tuple[bool, ...]  # the last three fetches, newest first
    last_ok: datetime | None
    first_attempt: datetime | None


@dataclass(frozen=True)
class AssessmentRow:
    item_id: int
    model: str
    prompt_version: str
    answer: dict[str, Any] | None
    guard_result: str
    reasons: list[str]
    input_tokens: int
    output_tokens: int
    trace_id: str


@dataclass(frozen=True)
class DigestItem:
    item_id: int
    reason: str  # kev | rated | not_rated | same_story
    placement: str  # message | file
    assessment_id: int | None = None


@dataclass(frozen=True)
class DigestInfo:
    id: int
    window_start: datetime
    window_end: datetime


@dataclass
class NewDigest:
    """A finished digest: stored together with its items and its notification, in one step."""

    run_id: int
    week: Week
    window_start: datetime
    window_end: datetime
    counts: dict[str, Any]
    markdown: str
    message: str
    filename: str
    cost_usd: float | None
    trace_id: str
    items: list[DigestItem] = field(default_factory=list)
    reported: list[int] = field(default_factory=list)  # failed notifications it names


class Store(Protocol):
    @property
    def outbox(self) -> Outbox: ...
    def start_run(
        self, job: str, now: datetime, trace_id: str | None = None
    ) -> int: ...
    def finish_run(
        self, run_id: int, status: str, now: datetime, error: str | None = None
    ) -> None: ...
    def fetch_history(self, source: str) -> FetchHistory: ...
    def save_fetch(self, run_id: int, now: datetime, row: FetchRow) -> None: ...
    def known_keys(self, keys: list[str]) -> set[str]: ...
    def save_items(
        self, run_id: int, source: str, now: datetime, items: list[FeedItem]
    ) -> int: ...
    def items_between(self, start: datetime, end: datetime) -> list[Item]: ...
    def last_window_end(self) -> datetime | None: ...
    def digest_for_week(self, week: Week) -> DigestInfo | None: ...
    def digest_week(self, digest_id: int) -> Week: ...
    def save_assessments(
        self, run_id: int, rows: list[AssessmentRow]
    ) -> dict[int, int]: ...
    def save_digest(self, d: NewDigest) -> int: ...
    def mark_delivered(self, digest_id: int) -> None: ...


def published(item: FeedItem) -> datetime:
    assert (
        item.published is not None
    )  # the collector dates every item before storing it
    return item.published


class MemoryStore:
    """In-memory Store for offline tests, same behaviour as the Postgres one."""

    def __init__(self) -> None:
        self.runs: dict[int, dict[str, Any]] = {}
        self.fetches: list[tuple[int, datetime, FetchRow]] = []
        self.items: dict[str, Item] = {}  # by URL key
        self.assessments: list[tuple[int, AssessmentRow]] = []
        self.digests: dict[int, NewDigest] = {}
        self.delivered: set[int] = set()
        self._outbox = MemoryOutbox()

    @property
    def outbox(self) -> Outbox:
        return self._outbox

    @property
    def notifications(self) -> list[dict[str, Any]]:
        return list(self._outbox.rows.values())

    def start_run(self, job: str, now: datetime, trace_id: str | None = None) -> int:
        run_id = len(self.runs) + 1
        self.runs[run_id] = {"job": job, "status": "running", "trace_id": trace_id}
        return run_id

    def finish_run(
        self, run_id: int, status: str, now: datetime, error: str | None = None
    ) -> None:
        self.runs[run_id].update(status=status, finished_at=now, error=error)

    def fetch_history(self, source: str) -> FetchHistory:
        rows = [(at, r.ok) for _, at, r in self.fetches if r.source == source]
        good = [at for at, ok in rows if ok]
        return FetchHistory(
            tuple(ok for _, ok in rows[::-1][:3]),
            good[-1] if good else None,
            rows[0][0] if rows else None,
        )

    def save_fetch(self, run_id: int, now: datetime, row: FetchRow) -> None:
        self.fetches.append((run_id, now, row))

    def known_keys(self, keys: list[str]) -> set[str]:
        return {k for k in keys if k in self.items}

    def _item_id(self) -> int:
        return len(self.items) + 1

    def save_items(
        self, run_id: int, source: str, now: datetime, items: list[FeedItem]
    ) -> int:
        before = len(self.items)
        for i in items:
            if i.url_key not in self.items:
                self.items[i.url_key] = Item(
                    self._item_id(),
                    source,
                    i.title,
                    i.url,
                    published(i),
                    i.excerpt,
                    i.cves,
                    now,
                )
        return len(self.items) - before

    def items_between(self, start: datetime, end: datetime) -> list[Item]:
        return [i for i in self.items.values() if start < i.first_seen <= end]

    def last_window_end(self) -> datetime | None:
        return max((d.window_end for d in self.digests.values()), default=None)

    def digest_for_week(self, week: Week) -> DigestInfo | None:
        for i, d in self.digests.items():
            if d.week == week:
                return DigestInfo(i, d.window_start, d.window_end)
        return None

    def digest_week(self, digest_id: int) -> Week:
        return self.digests[digest_id].week

    def save_assessments(
        self, run_id: int, rows: list[AssessmentRow]
    ) -> dict[int, int]:
        ids = {}
        for r in rows:
            self.assessments.append((run_id, r))
            ids[r.item_id] = len(self.assessments)
        return ids

    def save_digest(self, d: NewDigest) -> int:
        if self.digest_for_week(d.week):
            raise ValueError(f"a digest for week {d.week} is already stored")
        digest_id = len(self.digests) + 1
        self.digests[digest_id] = d
        self._outbox.add(digest_id, d.message, d.filename, d.markdown)
        self._outbox.mark_reported(d.reported)
        return digest_id

    def mark_delivered(self, digest_id: int) -> None:
        self.delivered.add(digest_id)


class DryRunStore(MemoryStore):
    """Reads what `base` holds, keeps everything new in memory. Never writes to `base`."""

    def __init__(self, base: Store):
        super().__init__()
        self.base = base

    @property
    def outbox(self) -> Outbox:
        return self.base.outbox

    def _item_id(self) -> int:
        return -len(self.items) - 1  # never the id of a stored item

    def fetch_history(self, source: str) -> FetchHistory:
        old, new = self.base.fetch_history(source), super().fetch_history(source)
        return FetchHistory(
            (new.recent_ok + old.recent_ok)[:3],
            new.last_ok or old.last_ok,
            old.first_attempt or new.first_attempt,
        )

    def known_keys(self, keys: list[str]) -> set[str]:
        return super().known_keys(keys) | self.base.known_keys(keys)

    def items_between(self, start: datetime, end: datetime) -> list[Item]:
        return self.base.items_between(start, end) + super().items_between(start, end)

    def last_window_end(self) -> datetime | None:
        return self.base.last_window_end()

    def digest_for_week(self, week: Week) -> DigestInfo | None:
        return self.base.digest_for_week(week)

    def digest_week(self, digest_id: int) -> Week:
        return self.base.digest_week(digest_id)

    def save_digest(self, d: NewDigest) -> int:
        raise RuntimeError("a dry run stores no digest")


def new_items(store: Store, items: Iterable[FeedItem]) -> list[FeedItem]:
    """Items whose URL key is not stored yet, each key once, in feed order."""
    unique = {i.url_key: i for i in reversed(list(items))}
    known = store.known_keys(list(unique))
    return [i for i in reversed(unique.values()) if i.url_key not in known]
