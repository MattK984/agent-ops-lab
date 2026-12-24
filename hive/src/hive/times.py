"""Times. The plant works in local time (Europe/Berlin), and so does every printed answer."""

from __future__ import annotations

from datetime import UTC, date, datetime, time
from zoneinfo import ZoneInfo

BERLIN = ZoneInfo("Europe/Berlin")
# "whatever is stored": later than every fact, still valid in Postgres and in every time zone
FOREVER = datetime(9999, 1, 1, tzinfo=UTC)


def local(value: str | None) -> datetime | None:
    """`YYYY-MM-DDTHH:MM`, read as local time."""
    return datetime.fromisoformat(value).replace(tzinfo=BERLIN) if value else None


def day_start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=BERLIN)


def day_end(day: date) -> datetime:
    """The last second of that day."""
    return datetime.combine(day, time(23, 59, 59), tzinfo=BERLIN)


def with_zone(value: str) -> datetime:
    """A time given by a person. Without a time zone it is refused, never guessed."""
    try:
        at = datetime.fromisoformat(value.strip())
        if at.tzinfo is not None:
            at.astimezone(BERLIN)  # outside of what a computer can show: OverflowError
            return at.astimezone(UTC)
    except (ValueError, OverflowError):
        raise ValueError(
            f"{value!r} is not a time; use for example 2026-12-22T13:00Z"
        ) from None
    raise ValueError(
        f"{value!r} has no time zone; add Z or an offset, for example 2026-12-22T13:00Z "
        "or 2026-12-22T14:00+01:00"
    )


def show(at: datetime | None) -> str:
    return (
        "never" if at is None else at.astimezone(BERLIN).strftime("%Y-%m-%d %H:%M %Z")
    )


def iso(at: datetime | None) -> str | None:
    return at.astimezone(BERLIN).isoformat() if at else None
