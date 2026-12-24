"""News digest: title and address of every item, and the CVEs it names. Read in full each time, so an item
gets its link when its CVE arrives later. No excerpt and no rating."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from hive import times
from hive.facts import (
    CODE,
    CVE,
    HAS_PROPERTIES,
    NAMES,
    NEWS,
    NEWS_ITEM,
    Entity,
    Fact,
)

ITEMS_SQL = """
SELECT id, source, title, url, published_at, cves, first_seen_at FROM news.items ORDER BY id
"""


@dataclass(frozen=True)
class ItemRow:
    id: int
    source: str
    title: str
    url: str
    published_at: datetime
    cves: list[str]
    first_seen_at: datetime


def read(conn: Any) -> list[ItemRow]:
    from psycopg.rows import class_row

    with conn.cursor(row_factory=class_row(ItemRow)) as cur:
        return cur.execute(ITEMS_SQL).fetchall()


def facts(items: list[ItemRow], known_cves: set[str]) -> list[Fact]:
    out = []
    for i in items:
        entity, ref = Entity(NEWS_ITEM, str(i.id)), f"news.items#{i.id}"
        value = {
            "source": i.source,
            "title": i.title,
            "url": i.url,
            "published": times.iso(i.published_at),
        }
        out.append(
            Fact(entity, HAS_PROPERTIES, None, CODE, i.first_seen_at, NEWS, ref, value)
        )
        out += [
            Fact(entity, NAMES, Entity(CVE, c), CODE, i.first_seen_at, NEWS, ref)
            for c in sorted({c.upper() for c in i.cves} & known_cves)
        ]
    return out
