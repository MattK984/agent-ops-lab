"""The daily job through its entry point: fetch rules, what is stored, exit code, resend."""

import time
from dataclasses import replace

import httpx
import pytest
from support import (
    MONDAY,
    SOURCES,
    URLS,
    FakeRater,
    Telegram,
    Web,
    at,
    days,
    entry,
    weekly,
)
from support import feed as rss

from news_digest.collect import run_collect
from news_digest.fetch import MAX_BYTES, Fetcher, FetchError
from news_digest.store import MemoryStore

NOW = at(22, 6)
IC = "industrial-cyber"
GOOD = rss(entry("Good", "https://ic.test/good", at(21)))


def collect(store, web, telegram=None, now=NOW):
    notifier = telegram.notifier if telegram else None
    return run_collect(store, web.fetcher(), SOURCES, notifier, now)


def titles(store):
    return sorted(i.title for i in store.items.values())


def row(store, source=IC):
    return [r for _, _, r in store.fetches if r.source == source][-1]


def test_stores_new_items_once():
    store, web = MemoryStore(), Web({IC: GOOD})
    assert collect(store, web) == 0
    assert (row(store).items_read, row(store).items_new) == (1, 1)
    assert collect(store, web) == 0
    assert (row(store).items_read, row(store).items_new) == (1, 0)
    assert titles(store) == ["Good"]
    assert len(store.fetches) == 2 * len(SOURCES)
    assert store.notifications == []


def test_same_article_with_tracking_link_is_known():
    twice = rss(
        entry("Good", "https://ic.test/good", at(21)),
        entry("Good again", "https://IC.test/good/?utm_source=rss#x", at(21)),
    )
    store = MemoryStore()
    collect(store, Web({IC: twice}))
    assert titles(store) == ["Good"]


def test_fourteen_day_limit():
    body = rss(
        entry("Exactly 14 days", "https://ic.test/1", NOW - days(14)),
        entry("Older", "https://ic.test/2", NOW - days(14.001)),
    )
    store = MemoryStore()
    collect(store, Web({IC: body}))
    assert titles(store) == ["Exactly 14 days"]


def test_item_without_date():
    store = MemoryStore()
    collect(store, Web({IC: rss(entry("Archive", "https://ic.test/1"))}))
    assert titles(store) == []  # first run of the source
    collect(store, Web({IC: rss(entry("Fresh", "https://ic.test/2"))}), now=at(23))
    (item,) = store.items.values()
    assert (item.title, item.published) == ("Fresh", at(23))


def redirect(url, code=302):
    return httpx.Response(code, headers={"location": url})


BOMB = (
    b'<!DOCTYPE lolz [<!ENTITY l "lol">'
    + b"".join(
        b'<!ENTITY l%d "%s">' % (n, (b"&l%d;" % (n - 1) if n else b"&l;") * 10)
        for n in range(9)
    )
    + b"]><rss><channel><title>&l8;</title></channel></rss>"
)


@pytest.mark.parametrize(
    ("reply", "error", "status"),
    [
        (redirect("http://ic.test/feed"), "not-https", None),
        (b"x" * 7_000_000, "too-large", 200),
        (httpx.ReadTimeout("slow"), "timeout", None),
        (httpx.ConnectError("no route"), "ConnectError", None),
        (httpx.Response(503), "http-status", 503),
        (b"<rss><channel><item>", "broken-xml", 200),
        (BOMB, "unsafe-xml", 200),
    ],
    ids=["to-http", "7-mb", "timeout", "connect", "503", "broken-xml", "bomb"],
)
def test_one_failed_source_does_not_stop_the_others(reply, error, status):
    store = MemoryStore()
    web = Web(
        {
            IC: reply,
            "iiot-world": rss(entry("Other", "https://iw.test/1", at(21))),
        }
    )
    assert collect(store, web) == 0
    assert (row(store).ok, row(store).error_type, row(store).http_status) == (
        False,
        error,
        status,
    )
    assert [r.source for _, _, r in store.fetches if not r.ok] == [IC]
    assert titles(store) == ["Other"]


def test_redirects():
    web = Web()
    start = "https://r.test/0"
    for n in range(5):
        web.pages[f"https://r.test/{n}"] = redirect(f"/{n + 1}", 301)
    web.pages["https://r.test/3"] = b"three"
    assert web.fetcher().get(start).body == b"three"
    web.pages["https://r.test/3"] = redirect("/4")
    web.pages["https://r.test/4"] = b"four"
    with pytest.raises(FetchError, match="too-many-redirects"):
        web.fetcher().get(start)


def test_http_address_is_never_requested():
    web = Web()
    with pytest.raises(FetchError, match="not-https"):
        web.fetcher().get("http://a.test/feed")
    assert web.requests == []


def test_http_source_counts_as_failed():
    store, web = MemoryStore(), Web({"iiot-world": GOOD})
    sources = [replace(s, url="http://ic.test/") if s.id == IC else s for s in SOURCES]
    assert run_collect(store, web.fetcher(), sources, None, NOW) == 0
    assert (row(store).ok, row(store).error_type) == (False, "not-https")
    assert titles(store) == ["Good"]


def test_reading_stops_at_the_limit():
    sent = []

    def endless():
        while True:
            sent.append(1)
            yield b"x" * 1_000_000

    web = Web({IC: lambda r: httpx.Response(200, content=endless())})
    with pytest.raises(FetchError, match="too-large"):
        web.fetcher().get(URLS[IC])
    assert len(sent) == MAX_BYTES // 1_000_000 + 1


def test_slow_drip_hits_the_total_time_limit():
    ticks = iter(range(0, 1000, 20))
    f = Fetcher(
        httpx.MockTransport(lambda r: httpx.Response(200, content=iter([b"x"] * 9))),
        clock=lambda: next(ticks),
    )
    with pytest.raises(FetchError, match="timeout"):
        f.get("https://a.test/")


def test_user_agent():
    web = Web()
    collect(MemoryStore(), web)
    assert {r.headers["user-agent"] for r in web.requests} == {"news-digest/0.1"}
    assert {str(r.url) for r in web.requests} == set(
        URLS.values()
    )  # no KEV, no article


def test_exit_1_only_if_every_source_failed():
    store = MemoryStore()
    web = Web({s: httpx.Response(500) for s in URLS})
    assert collect(store, web) == 1
    assert store.runs[1]["status"] == "failed"
    web.pages[URLS[IC]] = GOOD
    assert collect(store, web) == 0


def test_hostile_markup_is_parsed_in_linear_time():
    body = rss(
        entry("T", "https://ic.test/1", at(21), "<" * 1_000_000 + "<script>" * 9999)
    )
    start = time.monotonic()
    collect(MemoryStore(), Web({IC: body}))
    assert time.monotonic() - start < 10


# ---------------------------------------------------------------- outbox


def test_failed_send_stays_pending_and_the_daily_job_resends_it():
    store, telegram = MemoryStore(), Telegram(fail=1)
    code, _ = weekly(store, Web({IC: GOOD}), FakeRater(), telegram)
    assert code == 3
    (n,) = store.notifications
    assert (n["status"], n["attempts"], n["last_error"]) == (
        "pending",
        1,
        "telegram sendDocument: down",
    )
    assert store.delivered == set()
    assert collect(store, Web(), telegram, now=MONDAY + days(1)) == 0
    (n,) = store.notifications
    assert (n["status"], n["attempts"]) == ("sent", 2)
    assert store.delivered == {1}


def test_second_failure_gives_up_and_the_next_digest_names_it():
    store = MemoryStore()
    weekly(store, Web(), telegram=Telegram(fail=1))
    # a failed resend does not change the exit code of the daily job
    assert collect(store, Web(), Telegram(fail=1), now=MONDAY + days(1)) == 0
    assert store.notifications[0]["status"] == "failed"
    line = "⚠️ Not delivered after 2 attempts: digest of week 53 of 2026"
    code, text = weekly(store, Web(), now=MONDAY + days(7))
    assert code == 0 and line in text
    _, text = weekly(store, Web(), now=MONDAY + days(14))
    assert "Not delivered" not in text  # named once


def test_daily_job_without_telegram_keeps_it_pending():
    store = MemoryStore()
    weekly(store, Web(), telegram=Telegram(fail=1))
    assert collect(store, Web(), None, now=MONDAY + days(1)) == 0
    assert store.notifications[0]["status"] == "pending"
