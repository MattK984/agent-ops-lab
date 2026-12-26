"""Dates and times in a quote, German and English. The list of formats is closed: a date without a
year, or a time in any other form, is not found, and the guard then rejects the answer."""

from __future__ import annotations

import re
from datetime import UTC, date, datetime, time
from zoneinfo import ZoneInfo

BERLIN = ZoneInfo("Europe/Berlin")
LOCAL_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", re.ASCII)

_ENGLISH = [
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
]
_GERMAN = [
    "januar",
    "februar",
    "märz",
    "april",
    "mai",
    "juni",
    "juli",
    "august",
    "september",
    "oktober",
    "november",
    "dezember",
]
_EN, _DE = "|".join(_ENGLISH), "|".join(_GERMAN)
_FLAGS = re.IGNORECASE

_ISO_DATE = re.compile(r"(?<!\d)(?P<y>\d{4})-(?P<m>\d{2})-(?P<d>\d{2})(?!\d)")
_DOTTED = re.compile(r"(?<![\d.])(?P<d>\d{1,2})\.(?P<m>\d{1,2})\.(?P<y>\d{4})(?!\d)")
_DAY_MONTH = re.compile(
    rf"(?<!\d)(?P<d>\d{{1,2}}) (?P<m>{_EN}) (?P<y>\d{{4}})(?!\d)", _FLAGS
)
_MONTH_DAY = re.compile(
    rf"\b(?P<m>{_EN}) (?P<d>\d{{1,2}}), (?P<y>\d{{4}})(?!\d)", _FLAGS
)
_GERMAN_DATE = re.compile(
    rf"(?<!\d)(?P<d>\d{{1,2}})\. (?P<m>{_DE}) (?P<y>\d{{4}})(?!\d)", _FLAGS
)

# "9:00 pm" and "12:00 am" are not in the list. Reading them as 09:00 and 12:00 would be wrong, so they are
# not found at all. "09:00 am 19.01.2027" is German ("on") and fine.
_CLOCK = re.compile(
    r"(?<![\d+])(?<!\d:)(?!12:\d\d\s*a\.?m\b)(\d{1,2}):(\d{2})(?!:?\d)(?!\s*p\.?m\b)",
    _FLAGS,
)
_DOT_CLOCK = re.compile(r"(?<![\d.:,])(\d{1,2})\.(\d{2}) Uhr\b", _FLAGS)
_HOUR = re.compile(r"(?<![\d.:,])(\d{1,2}) Uhr\b(?! \d\d\b)", _FLAGS)  # not "10 Uhr 30"
_AM_PM = re.compile(r"(?<![\d.:,])(\d{1,2}) ([ap])m\b", _FLAGS)


def _month(name: str) -> int:
    name = name.lower()
    if name.isdigit():
        return int(name)
    return (_ENGLISH if name in _ENGLISH else _GERMAN).index(name) + 1


def dates_in(quote: str) -> set[date]:
    text, out = " ".join(quote.split()), set()
    for pattern in (_ISO_DATE, _DOTTED, _DAY_MONTH, _MONTH_DAY, _GERMAN_DATE):
        for m in pattern.finditer(text):
            try:
                out.add(date(int(m["y"]), _month(m["m"]), int(m["d"])))
            except ValueError:
                continue  # 31 February
    return out


def times_in(quote: str) -> set[time]:
    text = " ".join(quote.split())
    found = [
        (int(h), int(m)) for h, m in _CLOCK.findall(text) + _DOT_CLOCK.findall(text)
    ]
    found += [(int(h), 0) for h in _HOUR.findall(text)]
    for h, half in _AM_PM.findall(text):
        if 1 <= int(h) <= 12:
            found.append((int(h) % 12 + (12 if half.lower() == "p" else 0), 0))
    return {time(h, m) for h, m in found if h <= 23 and m <= 59}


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
