"""What the two readers of dates and times share: months, places in a text, and how their patterns are written."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

# fmt: off
ENGLISH_MONTHS = [
    "january|jan", "february|feb", "march|mar", "april|apr", "may", "june|jun", "july|jul", "august|aug",
    "september|sept|sep", "october|oct", "november|nov", "december|dec",
]
GERMAN_MONTHS = [
    "januar|jan", "februar|feb", "märz|mär|mrz", "april|apr", "mai", "juni|jun", "juli|jul", "august|aug",
    "september|sept|sep", "oktober|okt", "november|nov", "dezember|dez",
]
# fmt: on


@dataclass(frozen=True)
class Found[T]:
    """A date or a time, or both ends of a range, and where it stands in the text."""

    start: int
    end: int
    values: frozenset[T]


def pattern(text: str) -> re.Pattern[str]:
    """`_` is a space or a line break, `EN` and `DE` a month with or without its dot."""
    for name, months in (("EN", ENGLISH_MONTHS), ("DE", GERMAN_MONTHS)):
        text = text.replace(name, rf"(?:{'|'.join(months)})\b\.?")
    return re.compile(text.replace("_", r"\s+"), re.IGNORECASE)


def overlaps[T](start: int, end: int, found: Iterable[Found[T]]) -> bool:
    return any(start < f.end and f.start < end for f in found)


# "12:30 am 20.03.2027" is German, "on March 20": no half of the day. The digits would give a wrong time
_GERMAN_ON = pattern(
    r"_(?:\d{1,2}\.|(?:montag|dienstag|mittwoch|donnerstag|freitag|samstag|sonnabend|sonntag)"
    r"|(?:mo|di|mi|do|fr|sa|so)(?:\.|,?_\d{1,2}\.))"
)


def is_german_on(m: re.Match[str]) -> bool:
    return m["half"].lower() == "a" and bool(_GERMAN_ON.match(m.string, m.end()))
