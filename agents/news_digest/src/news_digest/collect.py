"""Daily collection (PROJ-14): read every feed, store what is new. No model call in this job.

    python -m news_digest.collect          # or: ops/run-job.sh news-collect-daily --force

A failed source is recorded and does not stop the others; the job exits 1 only if every source
failed. Afterwards it resends digests that are still pending."""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from news_digest.feeds import FeedError, FeedItem, parse_feed
from news_digest.fetch import Fetcher, FetchError
from news_digest.notify import TelegramNotifier, flush
from news_digest.sources import Source, load_sources
from news_digest.store import FetchRow, Store, new_items

MAX_AGE = timedelta(days=14)


def log(line: str) -> None:
    print(line, file=sys.stderr)


def date_and_filter(
    items: list[FeedItem], now: datetime, first_run: bool
) -> list[FeedItem]:
    """Items to store. Older than 14 days: no. Without a readable date: with the fetch time, but not
    in the first run of a source, where every item of the archive would look new."""
    out = []
    for i in items:
        if i.published is None:
            if not first_run:
                out.append(replace(i, published=now))
        elif i.published >= now - MAX_AGE:
            out.append(i)
    return out


def collect_source(
    store: Store, fetcher: Fetcher, source: Source, run_id: int, now: datetime
) -> FetchRow:
    try:
        fetched = fetcher.get(source.url)
    except FetchError as exc:
        return FetchRow(
            source.id, False, http_status=exc.status, error_type=str(exc.kind)
        )
    try:
        items = parse_feed(fetched.body)
    except FeedError as exc:
        return FetchRow(
            source.id, False, http_status=fetched.status, error_type=exc.kind
        )
    first_run = store.fetch_history(source.id).last_ok is None
    wanted = new_items(store, date_and_filter(items, now, first_run))
    new = store.save_items(run_id, source.id, now, wanted)
    return FetchRow(source.id, True, fetched.status, len(items), new)


def collect_all(
    store: Store, fetcher: Fetcher, sources: list[Source], run_id: int, now: datetime
) -> list[FetchRow]:
    rows = []
    for s in sources:
        row = collect_source(store, fetcher, s, run_id, now)
        store.save_fetch(run_id, now, row)
        log(
            f"source={s.id} result={'ok' if row.ok else 'failed'} http={row.http_status or '-'} "
            f"read={row.items_read} new={row.items_new}"
            + (f" error={row.error_type}" if row.error_type else "")
        )
        rows.append(row)
    return rows


def run_collect(
    store: Store,
    fetcher: Fetcher,
    sources: list[Source],
    notifier: TelegramNotifier | None,
    now: datetime,
) -> int:
    """One daily run; returns the exit code."""
    run_id = store.start_run("collect", now)
    try:
        rows = collect_all(store, fetcher, sources, run_id, now)
    except Exception as exc:
        store.finish_run(run_id, "failed", now, f"{type(exc).__name__}: {exc}"[:500])
        raise
    all_failed = not any(r.ok for r in rows)
    store.finish_run(
        run_id,
        "failed" if all_failed else "ok",
        now,
        "every source failed" if all_failed else None,
    )
    waiting = len(store.outbox.pending())
    if waiting and notifier is None:
        log(f"{waiting} pending digest(s) not resent: Telegram is not configured")
    elif waiting and notifier is not None:
        c = flush(store, notifier)
        log(f"resent={c['sent']} still_pending={c['pending']} given_up={c['failed']}")
    return 1 if all_failed else 0


def main(clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
    from news_digest.db import open_store

    sources = load_sources()
    store = open_store()
    fetcher = Fetcher()
    try:
        code = run_collect(
            store, fetcher, sources, TelegramNotifier.from_env(), clock()
        )
    finally:
        fetcher.close()
        store.close()
    raise SystemExit(code)


if __name__ == "__main__":
    main()
