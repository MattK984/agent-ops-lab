"""Is the news digest healthy? (PROJ-23) Prints the last runs, feeds and digests and what needs attention.

    python -m news_digest.status [--days N]    # N: runs of the last 1 to 31 days, default 7

Read-only: Postgres refuses every write on this connection. Nothing is fetched, no model is called, and no
feed text, message or model answer is read.

Exit codes: 0 nothing needs attention · 1 something does, or the start is refused · 2 bad argument."""

from __future__ import annotations

import argparse
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import TYPE_CHECKING

from news_digest.message import BERLIN, iso_week
from news_digest.sources import Source, load_sources
from news_digest.store import Week

if TYPE_CHECKING:
    from news_digest.db import PostgresStore

JOBS = ("collect", "weekly")
MIN_DAYS, DEFAULT_DAYS, MAX_DAYS = 1, 7, 31
DIGESTS_SHOWN = 4
FAILED_IN_A_ROW = 3
MAX_ERROR = 200
COLLECTED_WITHIN = timedelta(hours=26)
FINISHED_WITHIN = timedelta(minutes=60)
DIGEST_DUE_HOUR = 8  # Monday, Europe/Berlin


@dataclass(frozen=True)
class Run:
    job: str
    status: str  # running | ok | failed
    started: datetime
    error: str | None = None
    sources: int = 0  # fetch rows of this run
    sources_ok: int = 0
    items_new: int = 0


@dataclass(frozen=True)
class SourceState:
    id: str
    last_ok: datetime | None
    failing: bool = False  # the last three fetches failed
    error_type: str | None = None  # of the newest fetch


@dataclass(frozen=True)
class Digest:
    week: Week
    window_end: datetime
    notification: str | None  # pending | sent | failed; None: no message stored
    attempts: int
    in_message: int
    in_file: int
    cost_usd: Decimal | None
    trace_id: str | None


@dataclass(frozen=True)
class Status:
    """Everything the report says. Only `runs` depends on `days`."""

    now: datetime
    days: int
    runs: list[Run] = field(default_factory=list)  # newest first
    sources: list[SourceState] = field(default_factory=list)
    digests: list[Digest] = field(default_factory=list)  # newest first
    newest: dict[str, Run] = field(default_factory=dict)  # by job
    last_collected: datetime | None = None  # start of the last good collection
    has_digest_this_week: bool = False


# --- reading ---

RUNS_SQL = """
SELECT r.job, r.status, r.started_at, r.error, count(f.id),
       count(f.id) FILTER (WHERE f.ok), coalesce(sum(f.items_new), 0)
  FROM news.runs r LEFT JOIN news.fetches f ON f.run_id = r.id
 WHERE {where}
 GROUP BY r.id ORDER BY r.started_at DESC, r.id DESC
"""
RUNS_SINCE_SQL = RUNS_SQL.format(where="r.started_at >= %s")
NEWEST_RUNS_SQL = RUNS_SQL.format(
    where="r.id IN (SELECT DISTINCT ON (job) id FROM news.runs "
    "ORDER BY job, started_at DESC, id DESC)"
)
DIGESTS_SQL = """
SELECT d.iso_year, d.iso_week, d.window_end, n.status, coalesce(n.attempts, 0),
       (SELECT count(*) FROM news.digest_items WHERE digest_id = d.id AND placement = 'message'),
       (SELECT count(*) FROM news.digest_items WHERE digest_id = d.id AND placement = 'file'),
       d.cost_usd, d.trace_id
  FROM news.digests d
  LEFT JOIN LATERAL (SELECT status, attempts FROM news.notifications
                      WHERE d.id = ANY(ref_ids) ORDER BY id DESC LIMIT 1) n ON true
 ORDER BY d.window_end DESC, d.id DESC LIMIT %s
"""


def read_source(store: PostgresStore, source: str) -> SourceState:
    history = store.fetch_history(source)
    if len(history.recent_ok) < FAILED_IN_A_ROW or any(history.recent_ok):
        return SourceState(source, history.last_ok)
    newest = store.conn.execute(
        "SELECT error_type FROM news.fetches WHERE source = %s ORDER BY id DESC LIMIT 1",
        (source,),
    ).fetchone()
    return SourceState(source, history.last_ok, True, newest[0] if newest else None)


def read_status(
    store: PostgresStore, sources: list[Source], now: datetime, days: int
) -> Status:
    conn = store.conn
    since = now.astimezone(UTC) - timedelta(days=days)
    newest = [Run(*r) for r in conn.execute(NEWEST_RUNS_SQL)]
    collected = conn.execute(
        "SELECT max(started_at) FROM news.runs WHERE job = 'collect' AND status = 'ok'"
    ).fetchone()
    return Status(
        now=now,
        days=days,
        runs=[Run(*r) for r in conn.execute(RUNS_SINCE_SQL, (since,))],
        sources=[read_source(store, s.id) for s in sources],
        digests=[
            Digest((year, week), *rest)
            for year, week, *rest in conn.execute(DIGESTS_SQL, (DIGESTS_SHOWN,))
        ],
        newest={r.job: r for r in newest},
        last_collected=collected[0] if collected else None,
        has_digest_this_week=store.digest_for_week(iso_week(now)) is not None,
    )


# --- deciding ---


def attention(s: Status) -> list[str]:
    """One line per point that needs a person, in a fixed order."""
    now = s.now.astimezone(
        UTC
    )  # differences in real hours, also when the clocks change
    out = []
    if s.last_collected is None or now - s.last_collected > COLLECTED_WITHIN:
        out.append("no successful collection in the last 26 hours")
    newest = [s.newest[job] for job in JOBS if job in s.newest]
    for r in newest:
        if r.status == "failed":
            out.append(f"{r.job} run of {minute(r.started)} failed")
    for r in newest:
        if r.status == "running" and now - r.started > FINISHED_WITHIN:
            out.append(f"{r.job} run of {minute(r.started)} never finished")
    out += [
        f"source {x.id} failed three times in a row" for x in s.sources if x.failing
    ]
    for d in s.digests:
        if d.notification != "sent":
            out.append(f"digest {week_label(d.week)} is not delivered")
    berlin = now.astimezone(BERLIN)
    due = berlin.weekday() > 0 or berlin.hour >= DIGEST_DUE_HOUR
    if due and not s.has_digest_this_week:
        out.append(f"no digest for this week ({week_label(iso_week(now))})")
    return out


# --- rendering ---


def minute(at: datetime) -> str:
    return f"{at.astimezone(BERLIN):%Y-%m-%d %H:%M}"


def week_label(week: Week) -> str:
    return f"{week[0]}-W{week[1]:02d}"


def one_line(text: str) -> str:
    """Stored error text, safe for a terminal: no line break, control or invisible format character."""
    clean = "".join(
        " " if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c for c in text
    )
    return clean.strip()[:MAX_ERROR].rstrip()


def run_row(r: Run) -> list[str]:
    result = "no fetches"
    if r.sources:
        result = f"{r.sources_ok} of {r.sources} sources, {r.items_new} new items"
    error = one_line(r.error or "")
    return [
        minute(r.started),
        r.job,
        r.status,
        f"{result}: {error}" if error else result,
    ]


def source_row(s: SourceState) -> list[str]:
    text = f"last ok {minute(s.last_ok)}" if s.last_ok else "never read"
    if s.failing:
        text += f", last 3 fetches failed ({one_line(s.error_type or 'unknown')})"
    return [s.id, text]


def delivery(d: Digest) -> str:
    if d.notification is None:
        return "no message stored"
    if d.notification == "sent":
        return "sent"
    state = "pending" if d.notification == "pending" else "not delivered"
    return f"{state} ({d.attempts} attempts)"


def digest_row(d: Digest) -> list[str]:
    return [
        week_label(d.week),
        minute(d.window_end),
        delivery(d),
        f"{d.in_message} in message, {d.in_file} in file",
        "no price set" if d.cost_usd is None else f"${d.cost_usd:.4f}",
        f"trace {d.trace_id}" if d.trace_id else "no trace",
    ]


def section(title: str, rows: list[list[str]]) -> list[str]:
    """Columns as wide as their widest value, two spaces apart."""
    widths = [max(map(len, column)) for column in zip(*rows)]
    lines = [
        "  " + "  ".join(v.ljust(w) for v, w in zip(row, widths)).rstrip()
        for row in rows
    ]
    return [title, *(lines or ["  none"]), ""]


def render(s: Status) -> str:
    points = [f"  {p}" for p in attention(s)]
    return "\n".join(
        [
            f"News digest status, {minute(s.now)} Europe/Berlin",
            "",
            *section(f"Runs, last {s.days} days", [run_row(r) for r in s.runs]),
            *section("Sources", [source_row(x) for x in s.sources]),
            *section(
                f"Digests, last {DIGESTS_SHOWN}", [digest_row(d) for d in s.digests]
            ),
            *(["Attention:", *points] if points else ["Attention: nothing"]),
        ]
    )


# --- command ---


def whole_days(text: str) -> int:
    if text.isascii() and text.isdigit() and MIN_DAYS <= int(text) <= MAX_DAYS:
        return int(text)
    raise argparse.ArgumentTypeError(
        f"must be a whole number from {MIN_DAYS} to {MAX_DAYS}, not {text!r}"
    )


def main(
    argv: list[str] | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> None:
    from news_digest.db import open_store

    parser = argparse.ArgumentParser(prog="python -m news_digest.status")
    parser.add_argument(
        "--days",
        type=whole_days,
        default=DEFAULT_DAYS,
        metavar="N",
        help=f"show the runs of the last N days, {MIN_DAYS} to {MAX_DAYS} (default {DEFAULT_DAYS})",
    )
    args = parser.parse_args(argv)
    sources = load_sources()
    store = open_store(read_only=True)
    try:
        status = read_status(store, sources, clock(), args.days)
    finally:
        store.close()
    print(render(status))
    raise SystemExit(1 if attention(status) else 0)


if __name__ == "__main__":
    main()
