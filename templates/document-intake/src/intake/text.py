"""Small helpers for text from outside: compare it, search it, show it safely."""

from __future__ import annotations

import re
import unicodedata

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE | re.ASCII)


def collapse(text: str) -> str:
    """Every run of whitespace, also line breaks, as one space."""
    return " ".join(text.split())


def clean(text: str) -> str:
    """One line for a draft or a log, without control and invisible characters."""
    return "".join(
        c for c in collapse(text) if unicodedata.category(c) not in ("Cc", "Cf")
    )


def plain(text: str) -> str:
    """For searching words: one line, lower case, every kind of dash as "-", no invisible characters.
    Otherwise a soft hyphen in a word would hide it from a rule."""
    out = []
    for c in unicodedata.normalize("NFKC", text):
        category = unicodedata.category(c)
        if category != "Cf":
            out.append("-" if category == "Pd" else c)
    return collapse("".join(out)).casefold()


def names_word(text: str, word: str) -> bool:
    """Whether `text` contains `word` as a whole word. "scada-01" is not in "scada-011"."""
    return bool(
        re.search(rf"(?<!\w)(?<!\w-){re.escape(plain(word))}(?!-?\w)", plain(text))
    )


def visible(text: str) -> str:
    """Text for a person to check: line breaks and tabs stay, every other control or invisible character
    becomes its code, because it can hide or reverse what is on the screen."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(
        f"[U+{ord(c):04X}]"
        if c not in "\n\t" and unicodedata.category(c) in ("Cc", "Cf")
        else c
        for c in text
    )


def shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def find_cves(text: str) -> set[str]:
    return {m.upper() for m in CVE_RE.findall(text)}


def storable(value: object) -> object:
    """Without NUL characters and lone surrogates, which Postgres cannot store."""
    if isinstance(value, str):
        return value.replace("\x00", "").encode("utf-8", "replace").decode()
    if isinstance(value, dict):
        return {str(storable(k)): storable(v) for k, v in value.items()}
    if isinstance(value, list):
        return [storable(v) for v in value]
    return value
