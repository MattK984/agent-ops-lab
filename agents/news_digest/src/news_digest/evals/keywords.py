"""The baseline without a model: include an item if its title or excerpt contains one of these words.

The list was written by a separate AI agent that saw neither the cases nor their labels, only the topic
and the spec's examples. It is fixed: do not tune it."""

from __future__ import annotations

import re

KEYWORDS = (
    "ics",
    "ot",
    "scada",
    "plc",
    "critical infrastructure",
    "manufacturing",
    "factory",
    "industrial",
    "operational technology",
    "industrial control systems",
    "hmi",
    "iiot",
    "modbus",
    "siemens",
    "rockwell automation",
    "schneider electric",
    "predictive maintenance",
    "digital twin",
    "industrial ai",
    "smart factory",
    "power grid",
    "water utility",
    "kritis",
    "industrie",
    "kritische infrastrukturen",
)
_RE = re.compile(rf"\b(?:{'|'.join(map(re.escape, KEYWORDS))})\b", re.IGNORECASE)


def matches(title: str, excerpt: str) -> bool:
    """Whole words only: "ot" must not match "not"."""
    return bool(_RE.search(f"{title}\n{excerpt}"))
