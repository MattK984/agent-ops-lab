"""Small helpers for text from outside: compare it, find ids in it, show it safely."""

from __future__ import annotations

import re
import unicodedata

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE | re.ASCII)


def collapse(text: str) -> str:
    """Every run of whitespace, also line breaks, as one space."""
    return " ".join(text.split())


def clean(text: str) -> str:
    """One line for a message or draft, without control and invisible characters (they can reverse or
    hide text on the screen)."""
    return "".join(
        c for c in collapse(text) if unicodedata.category(c) not in ("Cc", "Cf")
    )


def shorten(text: str, limit: int | None) -> str:
    return (
        text
        if limit is None or len(text) <= limit
        else text[: limit - 1].rstrip() + "…"
    )


def find_cves(text: str) -> tuple[str, ...]:
    return tuple(sorted({m.upper() for m in CVE_RE.findall(text)}))


def storable(value: object) -> object:
    """Without NUL characters and lone surrogates, which Postgres cannot store."""
    if isinstance(value, str):
        return value.replace("\x00", "").encode("utf-8", "replace").decode()
    if isinstance(value, dict):
        return {str(storable(k)): storable(v) for k, v in value.items()}
    if isinstance(value, list):
        return [storable(v) for v in value]
    return value
