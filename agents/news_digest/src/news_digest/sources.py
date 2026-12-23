"""The fixed list of addresses this package may fetch: sources.yaml and the CISA KEV list."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

SOURCES_FILE = Path(__file__).resolve().parents[2] / "sources.yaml"
# The only address outside sources.yaml that may be fetched
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ADVISORY, NEWS = "advisory", "news"


@dataclass(frozen=True)
class Source:
    id: str
    url: str
    kind: str  # advisory | news
    language: str
    name: str  # shown in the message


def load_sources(path: Path = SOURCES_FILE) -> list[Source]:
    out: list[Source] = []
    for s in yaml.safe_load(path.read_text())["sources"]:
        if s["kind"] not in (ADVISORY, NEWS):
            raise SystemExit(f"{path.name}: unknown kind {s['kind']!r} for {s['id']}")
        out.append(
            Source(
                s["id"], s["url"], s["kind"], s["language"], s.get("name") or s["id"]
            )
        )
    if len({s.id for s in out}) != len(out):
        raise SystemExit(f"{path.name}: source ids must be unique")
    return out
