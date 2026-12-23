"""Which items the message shows, in which order. Decided in code, never by the model."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from news_digest.store import Item
from news_digest.stories import newest_first

MAX_ITEMS = 8
MAX_PER_SOURCE = 3
KEV, RATED, NOT_RATED = "kev", "rated", "not_rated"


@dataclass(frozen=True)
class Entry:
    """One numbered item."""

    item: Item
    reason: str  # kev | rated | not_rated (model off)
    headline: str
    why: str = ""
    importance: int = 0
    others: list[Item] = field(default_factory=list)  # same story, other sources


def select(entries: list[Entry]) -> tuple[list[Entry], list[Entry]]:
    """KEV advisories first, then by importance, then newest. At most 8, at most 3 per source.
    Returns the shown entries and those that did not fit, both in order."""
    shown: list[Entry] = []
    rest: list[Entry] = []
    per_source: Counter[str] = Counter()
    ordered = sorted(
        entries,
        key=lambda e: (e.reason != KEV, -e.importance, newest_first(e.item)),
    )
    for e in ordered:
        if len(shown) < MAX_ITEMS and per_source[e.item.source] < MAX_PER_SOURCE:
            shown.append(e)
            per_source[e.item.source] += 1
        else:
            rest.append(e)
    return shown, rest


def select_unrated(
    kev: list[Entry], news: list[Entry]
) -> tuple[list[Entry], list[Entry]]:
    """Model off: KEV advisories as usual, then the newest news titles, 8 items in total."""
    shown, rest = select(kev)
    news = sorted(news, key=lambda e: newest_first(e.item))
    room = MAX_ITEMS - len(shown)
    return shown + news[:room], rest + news[room:]
