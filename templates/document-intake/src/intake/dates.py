"""Dates and times in a text, German and English. The list of forms is closed (SPEC.md, "The guard"): a date without a
year, a slashed date with two readings, or a time in any other form is not found, and the guard then rejects the answer.

Two misreadings are known: "Version 2.4.27" is read as a date and "8 Uhr 30 Kartons" as 08:30. The text does not tell
them apart from "20.03.27" and "10 Uhr 30". They matter only if the model gives the same wrong value, so there are no
exceptions for them."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, time
from zoneinfo import ZoneInfo

BERLIN = ZoneInfo("Europe/Berlin")
LOCAL_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", re.ASCII)

# fmt: off
_ENGLISH = [
    "january|jan", "february|feb", "march|mar", "april|apr", "may", "june|jun", "july|jul", "august|aug",
    "september|sept|sep", "october|oct", "november|nov", "december|dec",
]
_GERMAN = [
    "januar|jan", "februar|feb", "märz|mär|mrz", "april|apr", "mai", "juni|jun", "juli|jul", "august|aug",
    "september|sept|sep", "oktober|okt", "november|nov", "dezember|dez",
]
# fmt: on
_MONTHS = {
    name: number
    for months in (_ENGLISH, _GERMAN)
    for number, names in enumerate(months, 1)
    for name in names.split("|")
}


@dataclass(frozen=True)
class Found[T]:
    """A date or a time, or both ends of a range, and where it stands in the text."""

    start: int
    end: int
    values: frozenset[T]


def _pattern(text: str) -> re.Pattern[str]:
    """`_` is a space or a line break, `EN` and `DE` a month with or without its dot."""
    for name, months in (("EN", _ENGLISH), ("DE", _GERMAN)):
        text = text.replace(name, rf"(?:{'|'.join(months)})\b\.?")
    return re.compile(text.replace("_", r"\s+"), re.IGNORECASE)


def _overlaps[T](m: re.Match[str], found: Iterable[Found[T]]) -> bool:
    return any(m.start() < f.end and f.start < m.end() for f in found)


# ---------------------------------------------------------------- dates

_TH = r"(?:st|nd|rd|th)?"
_BETWEEN_DAYS = r"(?:\s*[-–/]\s*|_(?:to|and|bis|bis_zum)_)"
_ALONE = r"(?<![\d.,:/-])"  # in front of a range: not in the middle of another number
_DAY_1, _DAY_2 = rf"{_ALONE}(?P<d1>\d{{1,2}})", r"(?P<d>\d{1,2})"
_YEAR = r"(?P<y>\d{4})(?!\d)"
_DATE_RANGES = [
    _pattern(p)
    for p in (
        # 29 and 30 May 2027, 29th to 30th of May 2027
        rf"{_DAY_1}{_TH}{_BETWEEN_DAYS}{_DAY_2}{_TH}(?:_of)?_(?P<m>EN),?_{_YEAR}",
        # May 29-30, 2027
        rf"\b(?P<m>EN)_{_DAY_1}{_TH}{_BETWEEN_DAYS}{_DAY_2}{_TH},?_{_YEAR}",
        # 29 May to 30 May 2027
        rf"{_DAY_1}{_TH}(?:_of)?_(?P<m1>EN){_BETWEEN_DAYS}{_DAY_2}{_TH}(?:_of)?_(?P<m>EN),?_{_YEAR}",
        # 29./30. Mai 2027, 29. bis zum 30. Mai 2027
        rf"{_DAY_1}\.{_BETWEEN_DAYS}{_DAY_2}\.\s*(?P<m>DE)_{_YEAR}",
        # 29.05. bis 30.05.2027
        rf"{_DAY_1}\.\s*(?P<m1>\d{{1,2}})\.{_BETWEEN_DAYS}{_DAY_2}\.\s*(?P<m>\d{{1,2}})\.\s*{_YEAR}",
    )
]
_DATES = [
    _pattern(p)
    for p in (
        r"(?<!\d)(?P<y>\d{4})-(?P<m>\d{2})-(?P<d>\d{2})(?!\d)",
        rf"(?<![\d.]){_DAY_2}\.\s*(?P<m>\d{{1,2}})\.\s*{_YEAR}",
        # two digits for the year only without spaces, and not in 10.3.27.5 or 20.03.08:00
        rf"(?<![\d.]){_DAY_2}\.(?P<m>\d{{1,2}})\.(?P<y>\d{{2}})(?![.:]?\d)",
        rf"(?<!\d){_DAY_2}{_TH}(?:_of)?_(?P<m>EN),?_{_YEAR}",
        rf"\b(?P<m>EN)_{_DAY_2}{_TH},?_{_YEAR}",
        rf"(?<!\d){_DAY_2}\.\s*(?P<m>DE)_{_YEAR}",
    )
]


def _date(year: str, month: str, day: str) -> date | None:
    name = month.lower().rstrip(".")
    try:
        return date(
            int(year) + (2000 if len(year) == 2 else 0),
            int(name) if name.isdecimal() else _MONTHS[name],
            int(day),
        )
    except (ValueError, KeyError):
        return None  # 31 February, or a month with an odd letter such as "Auguſt"


def find_dates(text: str) -> list[Found[date]]:
    """Every date with its place. A range whose first date can't be read or lies after the second is no range: then
    only the second date counts, and the first stays a plain number."""
    out: list[Found[date]] = []
    for pattern in _DATE_RANGES:
        for m in pattern.finditer(text):
            parts = m.groupdict()
            first = _date(m["y"], parts.get("m1") or m["m"], m["d1"])
            second = _date(m["y"], m["m"], m["d"])
            if first and second and first <= second and not _overlaps(m, out):
                out.append(Found(*m.span(), frozenset({first, second})))
    for pattern in _DATES:
        for m in pattern.finditer(text):
            found = _date(m["y"], m["m"], m["d"])
            if found and not _overlaps(m, out):
                out.append(Found(*m.span(), frozenset({found})))
    return out


# ---------------------------------------------------------------- times

_FREE = r"(?<![\d.:,+])"
_BETWEEN_TIMES = r"(?:\s*[-–]\s*|_(?:to|bis)_)"
_HALF = r"\s*(?P<half>[ap])\.?m\b"

# "12:30 am 20.03.2027" is German, "on March 20": no half of the day. The digits would give a wrong time
_GERMAN_ON = _pattern(
    r"_(?:\d{1,2}\.|(?:montag|dienstag|mittwoch|donnerstag|freitag|samstag|sonnabend|sonntag)"
    r"|(?:mo|di|mi|do|fr|sa|so)(?:\.|,?_\d{1,2}\.))"
)
# A day without a year behind "14 Uhr" is no minute: "20.03.", "20. März", "20 March", "29./30. Mai", "29. bis 30. Mai"
_DAY = _pattern(r"\d{1,2}(?:\.\s*(?:\d{1,2}\.|DE)|\.(?:/|_bis_)|_(?:EN|DE))")

_HOUR_MINUTES = _pattern(r"(?<![\d.:,])(?P<h>\d{1,2})_Uhr_(?P<min>\d\d)\b(?![.:,/-]\d)")
_HALF_RANGE = _pattern(
    rf"{_FREE}(?P<h1>\d{{1,2}})(?:[:.](?P<min1>\d\d))?{_BETWEEN_TIMES}(?P<h>\d{{1,2}})(?:[:.](?P<min>\d\d))?{_HALF}"
)
_HOUR_RANGE = _pattern(
    rf"{_FREE}(?P<h1>\d{{1,2}})(?:[:.](?P<min1>\d\d))?{_BETWEEN_TIMES}(?P<h>\d{{1,2}})(?:[:.](?P<min>\d\d))?_Uhr\b"
)
_HALF_TIME = _pattern(rf"{_FREE}(?P<h>\d{{1,2}})(?:[:.](?P<min>\d\d))?{_HALF}")
# A time with am or pm is read above or not at all. "09:00 am 19.01.2027" is German ("on") and 09:00 all the same
_CLOCK = _pattern(
    r"(?<![\d+])(?<!\d:)(?!12:\d\d\s*a\.?m\b)(?P<h>\d{1,2}):(?P<min>\d{2})(?!:?\d)(?!\s*p\.?m\b)"
)
_DOT_CLOCK = _pattern(r"(?<![\d.:,])(?P<h>\d{1,2})\.(?P<min>\d{2})_Uhr\b")
_HOUR = _pattern(r"(?<![\d.:,])(?P<h>\d{1,2})_Uhr\b")
_NOON = _pattern(r"\b(?P<after>after_)?noon\b")


def _time(hour: str, minute: str | None, half: str | None = None) -> time | None:
    h, m = int(hour), int(minute or 0)
    if half:
        if not 1 <= h <= 12:
            return None
        h = h % 12 + (12 if half.lower() == "p" else 0)
    return time(h, m) if h <= 23 and m <= 59 else None


def _is_german_on(m: re.Match[str]) -> bool:
    return m["half"].lower() == "a" and bool(_GERMAN_ON.match(m.string, m.end()))


def _same_without_half(m: re.Match[str]) -> bool:
    """ "8 am" is 08:00 in both languages, "12 am" is not."""
    return m["min"] is None and int(m["h"]) != 12


def _first_of_range(m: re.Match[str], second: time) -> time | None:
    """The first time takes the half of the day of the second one if it then lies before it. If not, a time with
    minutes is read as written, and an hour alone is not read."""
    same_half = _time(m["h1"], m["min1"], m["half"])
    if same_half and same_half < second:
        return same_half
    return _time(m["h1"], m["min1"]) if m["min1"] else None


def find_times(text: str) -> list[Found[time]]:
    """Every time of day with its place. Longer forms first: the 1:30 in "1:30 to 4 pm" is not 01:30."""
    days = find_dates(text)
    out: list[Found[time]] = []

    def day_at(position: int) -> bool:
        return bool(_DAY.match(text, position)) or any(
            d.start <= position < d.end for d in days
        )

    def ends_with_hour(m: re.Match[str]) -> bool:
        """ "12 Uhr", and not "12 Uhr 75" or "14 Uhr 20/03/2027"."""
        digits = re.compile(r"\s+(?=\d\d\b)").match(text, m.end())
        return not digits or day_at(digits.end())

    def collect(
        pattern: re.Pattern[str], read: Callable[[re.Match[str]], set[time] | None]
    ) -> None:
        for m in pattern.finditer(text):
            if not _overlaps(m, days) and not _overlaps(m, out) and (values := read(m)):
                out.append(Found(*m.span(), frozenset(values)))

    def one(m: re.Match[str]) -> set[time] | None:
        parts = m.groupdict()
        half = parts.get("half")
        if half and _is_german_on(m) and not _same_without_half(m):
            return None
        found = _time(m["h"], parts.get("min"), half)
        return {found} if found else None

    def half_range(m: re.Match[str]) -> set[time] | None:
        second = _time(m["h"], m["min"], m["half"])
        if second is None or _is_german_on(m):
            return None
        first = _first_of_range(m, second)
        return {first, second} if first else None

    def hour_range(m: re.Match[str]) -> set[time] | None:
        first, second = _time(m["h1"], m["min1"]), _time(m["h"], m["min"])
        return {first, second} if first and second and ends_with_hour(m) else None

    collect(_HOUR_MINUTES, lambda m: None if day_at(m.start("min")) else one(m))
    collect(_HALF_RANGE, half_range)
    collect(_HOUR_RANGE, hour_range)
    collect(_HALF_TIME, one)
    collect(_CLOCK, one)
    collect(_DOT_CLOCK, one)
    collect(_HOUR, lambda m: one(m) if ends_with_hour(m) else None)
    collect(_NOON, lambda m: None if m["after"] else {time(12)})
    return out


def dates_in(text: str) -> set[date]:
    return {d for f in find_dates(text) for d in f.values}


def times_in(text: str) -> set[time]:
    return {t for f in find_times(text) for t in f.values}


def without_known(text: str, document: str) -> str:
    """`text` with a space in place of every date and time that is also in `document`, in whatever form. A range goes
    only if all of it is in the document."""
    dates, times = dates_in(document), times_in(document)
    places = [(f.start, f.end) for f in find_dates(text) if f.values <= dates]
    places += [(f.start, f.end) for f in find_times(text) if f.values <= times]
    for start, end in sorted(places, reverse=True):
        text = f"{text[:start]} {text[end:]}"
    return text


def parse_local(value: str) -> datetime | None:
    """`YYYY-MM-DDTHH:MM` without a time zone, or None."""
    if not LOCAL_RE.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def readings(local: datetime) -> list[datetime]:
    """What a local time can mean. Two different times only when the clock is put back."""
    return [local.replace(tzinfo=BERLIN, fold=f).astimezone(UTC) for f in (0, 1)]


def earliest(local: datetime) -> datetime:
    return min(readings(local))


def latest(local: datetime) -> datetime:
    return max(readings(local))


def show(local: datetime) -> str:
    return f"{local:%Y-%m-%d %H:%M}"


def show_real(at: datetime) -> str:
    """The time of an action, for the page and the audit."""
    return f"{at.astimezone(BERLIN):%Y-%m-%d %H:%M:%S} (Europe/Berlin)"
