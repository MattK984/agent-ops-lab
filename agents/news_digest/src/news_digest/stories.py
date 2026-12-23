"""The same story on two sites: compared by title, decided in code."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from news_digest.store import Item

SAME_STORY_PERCENT = 60
MIN_WORD = 4
_WORD_RE = re.compile(r"[^\W_]+")


@dataclass
class Story:
    item: Item  # the earliest one; only this goes to the model
    others: list[Item] = field(default_factory=list)


def title_words(title: str) -> frozenset[str]:
    return frozenset(w for w in _WORD_RE.findall(title.lower()) if len(w) >= MIN_WORD)


def same_story(a: str, b: str) -> bool:
    """The titles share at least 60 % of their words (Jaccard, in whole numbers)."""
    wa, wb = title_words(a), title_words(b)
    union = len(wa | wb)
    return union > 0 and 100 * len(wa & wb) >= SAME_STORY_PERCENT * union


def merge_stories(items: list[Item]) -> list[Story]:
    """One story per group, newest first. The earliest item of a group is kept."""
    stories: list[Story] = []
    for item in sorted(items, key=lambda i: (i.published, i.id)):
        for s in stories:
            if same_story(s.item.title, item.title):
                s.others.append(item)
                break
        else:
            stories.append(Story(item))
    return sorted(stories, key=lambda s: newest_first(s.item))


def newest_first(item: Item) -> tuple[float, int]:
    return -item.published.timestamp(), item.id
