"""Fakes for the two entry points: a web with made-up feeds, a model, Telegram and a fixed clock.

All feed text here is made up. Nothing is copied from a real feed."""

from __future__ import annotations

import io
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from typing import Any
from xml.sax.saxutils import escape

import httpx

from news_digest.fetch import Fetcher
from news_digest.notify import TelegramNotifier
from news_digest.rating import Outcome, Rating, RatingInput
from news_digest.sources import KEV_URL, load_sources
from news_digest.store import MemoryStore
from news_digest.weekly import Settings, run_weekly

MONDAY = datetime(2026, 12, 28, 6, 30, tzinfo=UTC)  # 07:30 in Berlin, ISO week 53
SOURCES = load_sources()
URLS = {s.id: s.url for s in SOURCES}
TOKEN = "123:SECRETTOKEN"


def at(day: int, hour: int = 9, month: int = 12) -> datetime:
    return datetime(2026, month, day, hour, tzinfo=UTC)


def entry(
    title: str,
    link: str,
    published: datetime | str | None = None,
    text: str = "",
) -> str:
    """One RSS item. `text` is HTML, as in real feeds."""
    if isinstance(published, datetime):
        published = format_datetime(published)
    date = f"<pubDate>{published}</pubDate>" if published else ""
    return (
        f"<item><title>{escape(title)}</title><link>{escape(link)}</link>{date}"
        f"<description>{escape(text)}</description></item>"
    )


def feed(*entries: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>t</title>'
        f"{''.join(entries)}</channel></rss>"
    ).encode()


def kev(*cves: str) -> bytes:
    return json.dumps(
        {"vulnerabilities": [{"cveID": c} for c in cves or ("CVE-2026-0001",)]}
    ).encode()


Reply = bytes | httpx.Response | Exception | Callable[[httpx.Request], httpx.Response]


class Web:
    """Every source answers with an empty feed unless a test says otherwise."""

    def __init__(
        self, feeds: dict[str, Reply] | None = None, kev_list: Reply | None = None
    ):
        self.pages: dict[str, Reply] = {url: feed() for url in URLS.values()}
        self.pages[KEV_URL] = kev() if kev_list is None else kev_list
        self.requests: list[httpx.Request] = []
        for source, reply in (feeds or {}).items():
            self.pages[URLS[source]] = reply

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        reply = self.pages.get(str(request.url), httpx.Response(404))
        if isinstance(reply, Exception):
            raise reply
        if isinstance(reply, bytes):
            return httpx.Response(200, content=reply)
        if isinstance(reply, httpx.Response):
            # a fresh copy: a response object can be read only once
            return httpx.Response(
                reply.status_code, headers=reply.headers, content=reply.content
            )
        return reply(request)

    def fetcher(self) -> Fetcher:
        return Fetcher(httpx.MockTransport(self.handler))


class FakeRater:
    """Answers from a table by title; everything else is left out."""

    model = "fake:model"

    def __init__(self, answers: dict[str, dict[str, Any] | Outcome] | None = None):
        self.answers = answers or {}
        self.seen: list[RatingInput] = []

    def __call__(self, items: list[RatingInput]) -> list[Outcome]:
        self.seen += items
        return [self._one(i) for i in items]

    def _one(self, i: RatingInput) -> Outcome:
        a = self.answers.get(i.title, {"include": False, "topic": "none"})
        if isinstance(a, Outcome):
            return a
        rating = Rating(
            **{
                "item_id": i.item_id,
                "include": True,
                "topic": "ot_security",
                "importance": 2,
                "headline": f"Headline: {i.title}"[:110],
                "why": "Check whether your plant is affected.",
                **a,
            }
        )
        return Outcome(
            rating, raw=rating.model_dump(), input_tokens=1000, output_tokens=100
        )


def down(items: list[RatingInput]) -> list[Outcome]:
    return [Outcome(None, "APIConnectionError: down", answered=False) for _ in items]


class DownRater:
    model = "fake:model"

    def __call__(self, items: list[RatingInput]) -> list[Outcome]:
        return down(items)


class Telegram:
    """Records every send. `fail` = how many of the next calls are refused."""

    def __init__(self, fail: int = 0):
        self.fail = fail
        self.calls: list[tuple[str, str]] = []  # method, body
        self.notifier = TelegramNotifier(
            TOKEN, "42", httpx.Client(transport=httpx.MockTransport(self.handler))
        )

    def handler(self, request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        self.calls.append((method, request.content.decode()))
        if self.fail:
            self.fail -= 1
            return httpx.Response(500, json={"ok": False, "description": "down"})
        return httpx.Response(
            200, json={"ok": True, "result": {"message_id": len(self.calls)}}
        )


def weekly(
    store: MemoryStore,
    web: Web,
    rater: Any = None,
    telegram: Telegram | None = None,
    now: datetime = MONDAY,
    settings: Settings | None = None,
    model_off: bool = False,
) -> tuple[int, str]:
    """Run the weekly job; returns the exit code and the stored message."""
    code = run_weekly(
        store,
        web.fetcher(),
        SOURCES,
        None if model_off else (rater or FakeRater()),
        (telegram or Telegram()).notifier,
        now,
        settings or Settings(),
    )
    return code, store.notifications[-1]["caption"] if store.notifications else ""


def dry_run(
    store: Any,
    web: Web,
    rater: Any = None,
    now: datetime = MONDAY,
    model_off: bool = False,
) -> str:
    out = io.StringIO()
    code = run_weekly(
        store,
        web.fetcher(),
        SOURCES,
        None if model_off else (rater or FakeRater()),
        None,
        now,
        dry_run=True,
        out=out,
    )
    assert code == 0
    return out.getvalue()


def visible(message: str) -> str:
    return re.sub(r"<[^>]*>", "", message)


def days(n: float) -> timedelta:
    return timedelta(days=n)
