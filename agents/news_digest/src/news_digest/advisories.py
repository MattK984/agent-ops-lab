"""Advisories without a model: CISA KEV decides which one is listed, the rest is counted."""

from __future__ import annotations

import json
from collections import Counter

from news_digest.feeds import CVE_RE
from news_digest.fetch import Fetcher, FetchError
from news_digest.sources import KEV_URL
from news_digest.store import Item

REPEATED_MIN = 3


def read_kev(fetcher: Fetcher) -> frozenset[str] | None:
    """The CVE ids in CISA KEV, or None if the list can't be read."""
    try:
        doc = json.loads(fetcher.get(KEV_URL).body)
        ids = frozenset(v["cveID"].upper() for v in doc["vulnerabilities"])
    except (
        FetchError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        RecursionError,
    ):
        return None
    # an empty or foreign list is a broken download, not "nothing is exploited"
    return ids if ids and all(CVE_RE.fullmatch(i) for i in ids) else None


def exploited(item: Item, kev: frozenset[str] | None) -> list[str]:
    return sorted(set(item.cves) & (kev or frozenset()))


def exploited_sentence(cves: list[str]) -> str:
    return f"Known to be exploited (CISA KEV): {', '.join(cves)}."


def repeated_cves(advisories: list[Item]) -> list[tuple[str, int]]:
    """CVEs in three or more advisories, most frequent first."""
    counts = Counter(c for a in advisories for c in set(a.cves))
    return sorted(
        ((c, n) for c, n in counts.items() if n >= REPEATED_MIN),
        key=lambda x: (-x[1], x[0]),
    )
