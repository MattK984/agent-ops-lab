"""Hours whose meaning depends on the words around them: "vier Uhr nachmittags", "half past 9 am", "10 past 9 am".

The reader goes over the text once, from hour to hour. Each one becomes a clear time, an unclear time with two
readings, or no time at all. No other form may read it again: the 9 in "10 past 9 am" is not 09:00.

SPEC.md, "Dates and times", has the forms."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import time

from intake.forms import Found, is_german_on, overlaps, pattern

# ---------------------------------------------------------------- numbers in words

# fmt: off
_ENGLISH = [
    "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen",
    "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen",
]
_GERMAN = [
    "eins", "zwei", "drei", "vier", "fünf", "sechs", "sieben", "acht", "neun", "zehn", "elf", "zwölf", "dreizehn",
    "vierzehn", "fünfzehn", "sechzehn", "siebzehn", "achtzehn", "neunzehn",
]
# fmt: on


def _plain(word: str) -> str:
    return word.replace("ü", "ue").replace("ö", "oe").replace("ß", "ss")


def _any(words: Iterable[str]) -> str:
    """One of these words, also written without the German letters. The longest first."""
    both = {spelling for word in words for spelling in (word, _plain(word))}
    return "|".join(sorted(both, key=lambda w: (-len(w), w)))


_ENGLISH_HOURS = {word: n for n, word in enumerate(_ENGLISH[:12], 1)}
_GERMAN_HOURS = {word: n for n, word in enumerate(_GERMAN, 1)} | {
    "zwanzig": 20, "einundzwanzig": 21, "zweiundzwanzig": 22, "dreiundzwanzig": 23,
}  # fmt: skip
_GERMAN_HOURS |= {_plain(word): n for word, n in _GERMAN_HOURS.items()} | {"ein": 1}
_HOURS = _ENGLISH_HOURS | _GERMAN_HOURS

# 1 to 59. Without "ein": "um 9 Uhr ein Techniker"
_MINUTES = (
    rf"(?:(?:twenty|thirty|forty|fifty)(?:[\s-](?:{_any(_ENGLISH[:9])}))?|{_any(_ENGLISH)}"
    rf"|(?:(?:ein|{_any(_GERMAN[1:9])})und)?(?:{_any(['zwanzig', 'dreißig', 'vierzig', 'fünfzig'])})|{_any(_GERMAN)})"
)

# ---------------------------------------------------------------- parts of the day

_MORNING = (time(1), time(11, 59))
_NOON = (time(11), time(14, 59))
_AFTERNOON = (time(12), time(18, 59))
_EVENING = (time(17), time(23, 59))
# Of the two readings of an hour, the one in the range counts. Both ends belong to it
_PARTS = {
    "in the morning": _MORNING, "morgens": _MORNING, "am morgen": _MORNING, "früh": _MORNING, "vormittags": _MORNING,
    "mittags": _NOON,
    "in the afternoon": _AFTERNOON, "nachmittags": _AFTERNOON, "am nachmittag": _AFTERNOON,
    "in the evening": _EVENING, "abends": _EVENING, "am abend": _EVENING,
}  # fmt: skip
_PART = rf"(?P<part>{'|'.join(_PARTS).replace(' ', '_')})\b"

# ---------------------------------------------------------------- an hour, and what stands around it

# In front of a number: no letter, no part of another number, and not the hyphen of "pump-01"
_ALONE = r"(?<![\w+])(?<!\d[.,:/])(?<![^\W\d]-)"
_HALF_AND_QUARTER = {  # minutes, and whether they belong to the hour before
    "half past": (30, False), "quarter past": (15, False), "viertel nach": (15, False),
    "quarter to": (45, True), "viertel vor": (45, True), "halb": (30, True),
}  # fmt: skip
_OTHER_QUARTERS = ("dreiviertel", "viertel", "half")  # "viertel neun": not read
_HOUR = pattern(
    rf"(?P<quarter>\b(?:{'|'.join((*_HALF_AND_QUARTER, *_OTHER_QUARTERS)).replace(' ', '_')})_)?"
    rf"{_ALONE}(?:(?P<h>\d{{1,2}})(?!\d)(?:[:.](?P<min>\d\d)(?![.:]?\d))?(?![.:]\d)"
    rf"|(?<!-)(?P<word>{_any(set(_HOURS) - {'ein'})}|ein(?=_Uhr\b))\b(?!-))"
    r"(?:_(?P<uhr>Uhr)\b(?:_(?P<min2>\d\d)\b(?![.:,/-]\d))?|_?(?P<clock>o['’]?clock)\b)?"
    # "8 am Abend" is German
    r"(?:\s*(?P<half>[ap])\.?m\b\.?(?!_(?:Morgen|Nachmittag|Abend)\b))?"
)

_PART_BEHIND = pattern(rf"_{_PART}")
_PART_BEFORE = pattern(
    rf"\b{_PART}(?P<link>_(?:um|at|ab|gegen|von|from|zwischen|between))?_$"
)
_MINUTES_BEHIND = pattern(rf"_{_MINUTES}\b")
_DIGIT_BEHIND = pattern(r"_(?=\d)")
_PERCENT_BEHIND = pattern(r"\s*[%°]")
_WORD_BEFORE = pattern(rf"(?<![\w-]){_MINUTES}[\s-]+$")
_MINUTES_BEFORE = pattern(
    rf"{_ALONE}(?:(?P<digits>0?[1-9]|[1-5]\d)|{_MINUTES})(?P<unit>_(?:minutes?|Minuten?|Min\.?))?"
    r"_(?P<link>past|to|nach|vor)_$"
)
_RANGE_BEFORE = pattern(r"\b(?:from|(?P<two>between|zwischen)|von)_$")
_AT_BEFORE = pattern(r"\b(?:um|at)_$")
_MONTH_BEFORE = pattern(r"(?P<day>\d(?:st|nd|rd|th|\.)?_(?:of_)?)?\bEN_$")
_TO = pattern(r"\s*[-–]\s*|_(?:to|bis)_")
_AND = pattern(r"_(?:and|und)_")
_REACH = 80  # how many characters in front of an hour are looked at


@dataclass(frozen=True)
class _Hour:
    """An hour with its minutes and "Uhr", "o'clock", am or pm. The part of the day is not in here."""

    start: int
    end: int
    hour: int
    minute: int
    half: str | None  # "a" or "p"
    in_digits: bool  # "9", "9:30 Uhr", and neither "nine" nor "half past 9"
    quarter: bool  # with half or quarter
    minutes_given: bool  # in digits
    unit: str  # "uhr", "clock" or nothing
    valid: bool

    def readings(self) -> set[time]:
        """Two times of day, or one if the text says which, or none."""
        if not self.valid or self.hour > 23 or self.minute > 59:
            return set()
        if not 1 <= self.hour <= 12:
            return set() if self.half else {time(self.hour, self.minute)}
        early = time(self.hour % 12, self.minute)
        late = time(early.hour + 12, self.minute)
        return {"a": {early}, "p": {late}, None: {early, late}}[self.half]

    def as_written(self) -> time | None:
        """The one time that this hour can only mean outside its part of the day: "9 am", "15 Uhr", "9:30"."""
        known = self.readings()
        if len(known) == 1:
            return next(iter(known))
        return time(self.hour, self.minute) if known and self.minutes_given else None


def _hour(m: re.Match[str], is_day: Callable[[int], bool]) -> _Hour:
    word = (m["word"] or "").lower()
    quarter = " ".join((m["quarter"] or "").lower().split())
    hour = _HOURS[word] if word else int(m["h"])
    end, half, valid = m.end(), m["half"], True
    minutes = m["min"]
    if m["min2"] and is_day(m.start("min2")):  # "vierzehn Uhr 20.03.2027"
        end, half = m.end("uhr"), None
    elif m["min2"]:
        valid, minutes = minutes is None, m["min2"]
    german = word in _GERMAN_HOURS or quarter in ("halb", "viertel nach", "viertel vor")
    if half and (german or m["uhr"] or is_german_on(m)):  # "um zehn am Samstag"
        end, half = len(m.string[: m.start("half")].rstrip()), None
    minute = int(minutes or 0)
    if quarter:
        minute, before = _HALF_AND_QUARTER.get(quarter, (0, False))
        valid = quarter in _HALF_AND_QUARTER and minutes is None and 1 <= hour <= 12
        # "quarter to 12 pm": before noon or before midnight
        valid = valid and not (before and half and hour == 12)
        hour = (hour - 1 or 12) if before else hour
    return _Hour(
        start=m.start(),
        end=end,
        hour=hour,
        minute=minute,
        half=half.lower() if half else None,
        in_digits=not word and not quarter,
        quarter=bool(quarter),
        minutes_given=minutes is not None,
        unit="uhr" if m["uhr"] else "clock" if m["clock"] else "",
        valid=valid,
    )


# ---------------------------------------------------------------- the reader


class Phrases:
    """`clear` and `unclear` times with their places, and the places that no other form may read."""

    def __init__(self, text: str, is_day: Callable[[int], bool]):
        self.clear: list[Found[time]] = []
        self.unclear: list[Found[time]] = []
        self.taken: list[Found[time]] = []
        self._no_time: list[Found[time]] = []
        self._text, self._is_day = text, is_day
        self._used = (
            -1
        )  # where the part of the day stands that belongs to the last hour
        position = 0
        while hour := self._next(position):
            position = self._read(hour)
        # "um vier nach neun" is known to be no "um vier" only when the nine is read
        for found in (self.clear, self.unclear):
            found[:] = [f for f in found if not overlaps(f.start, f.end, self._no_time)]
        self.taken += self._no_time

    def _next(self, position: int) -> _Hour | None:
        for m in _HOUR.finditer(self._text, position):
            if not (m["h"] and not m["quarter"] and self._is_day(m.start("h"))):
                return _hour(m, self._is_day)
        return None

    def _hour_at(self, position: int) -> _Hour | None:
        m = _HOUR.match(self._text, position)
        return _hour(m, self._is_day) if m and not self._is_day(position) else None

    # ------------------------------------------------ what stands around an hour

    def _before(
        self, form: re.Pattern[str], position: int
    ) -> tuple[re.Match[str] | None, int]:
        """The match that ends right at `position`, and where it starts in the whole text."""
        offset = max(0, position - _REACH)
        m = form.search(self._text[offset:position])
        return m, offset + m.start() if m else -1

    def _part_before(self, hour: _Hour, more: _Hour | None) -> str | None:
        """Not the part that belongs to the hour before: "9 Uhr morgens bis ...". And not "nachmittags 4 Kartons"."""
        m, start = self._before(_PART_BEFORE, hour.start)
        if m is None or start == self._used:
            return None
        an_hour = any(h.unit or h.half or h.minutes_given or h.quarter for h in (hour, more) if h)  # fmt: skip
        return _name(m) if m["link"] or an_hour else None

    def _part_behind(self, hour: _Hour) -> tuple[str | None, int]:
        m = _PART_BEHIND.match(self._text, hour.end)
        return (_name(m), m.end()) if m else (None, hour.end)

    def _starts_wrong(self, hour: _Hour, part: str | None) -> int | None:
        """Where the words start that make this hour no full hour: "10 past", "ten to", "twenty". None: there are none."""
        if hour.minutes_given:
            return None
        m, start = self._before(_MINUTES_BEFORE, hour.start)
        if m and m["link"].lower() != "to":
            return start
        # "5 to 9 am" stays a range, and so does "from ten to 4 pm"
        plain = m and m["digits"] and not m["unit"] and hour.in_digits and part is None
        if m and not plain and not hour.quarter:
            introduced, _ = self._before(_RANGE_BEFORE, start)
            if m["unit"] or introduced is None:
                return start
        if not hour.in_digits and not hour.quarter:
            m, start = self._before(_WORD_BEFORE, hour.start)
            return start if m else None
        if hour.in_digits and part and not (hour.unit or hour.half):
            m, start = self._before(_MONTH_BEFORE, hour.start)  # "March 9"
            return start if m and not m["day"] else None
        return None

    def _goes_on(self, hour: _Hour) -> int | None:
        """Where minutes in words end: "9 Uhr dreißig". None: there are none."""
        if hour.minutes_given or hour.half or hour.quarter:
            return None
        if hour.in_digits and not hour.unit:
            return None
        if m := _MINUTES_BEHIND.match(self._text, hour.end):
            return m.end()
        if hour.in_digits:
            return None  # the forms with digits look at digits themselves
        m = _DIGIT_BEHIND.match(self._text, hour.end)
        return m.end() if m and not self._is_day(m.end()) else None

    # ------------------------------------------------ from an hour to a time

    def _add(
        self, found: list[Found[time]], start: int, end: int, values: Iterable[time]
    ) -> int:
        """Keep it, or note the place as no time if there is no value."""
        place = Found(start, end, frozenset(values))
        (found if place.values else self._no_time).append(place)
        self.taken.append(place)
        return end

    def _read(self, hour: _Hour) -> int:
        """Read this hour, or the range that starts with it, and say where to go on."""
        front, _ = self._before(_RANGE_BEFORE, hour.start)
        link = _TO.match(self._text, hour.end)
        if link is None and front and front["two"]:
            link = _AND.match(self._text, hour.end)
        second = self._hour_at(link.end()) if link else None
        before = self._part_before(hour, second)
        if second and self._goes_on(second) is None:
            behind, end = self._part_behind(second)
            if part := before or behind:
                if before is None:
                    self._used = end - len(self._text[second.end : end].lstrip())
                else:
                    end = second.end
                start = self._starts_wrong(hour, part)
                values = _range(hour, second, _PARTS[part], bool(front), before is None)
                return self._add(
                    self.clear,
                    hour.start if start is None else start,
                    end,
                    values if start is None else (),
                )
        return self._read_one(hour, before)

    def _read_one(self, hour: _Hour, part: str | None) -> int:
        end = hour.end
        if part is None:
            part, end = self._part_behind(hour)
            if part:
                self._used = end - len(self._text[hour.end : end].lstrip())
        wrong_end = self._goes_on(hour)
        wrong_start = self._starts_wrong(hour, part)
        if wrong_end is not None or wrong_start is not None:
            start = hour.start if wrong_start is None else wrong_start
            return self._add(self.clear, start, max(end, wrong_end or 0), ())
        if part:
            low, high = _PARTS[part]
            values = {t for t in hour.readings() if low <= t <= high}
            return self._add(self.clear, hour.start, end, values)
        return self._read_alone(hour)

    def _read_alone(self, hour: _Hour) -> int:
        """Without a part of the day."""
        readings = hour.readings()
        if hour.in_digits:
            if hour.half or hour.minutes_given or hour.unit == "uhr":
                return hour.end  # one of the forms with digits
            if len(readings) == 2 and (hour.unit or self._is_at(hour)):
                # not taken: "at 9 to 11 am" is a range
                self.unclear.append(Found(hour.start, hour.end, frozenset(readings)))
            return hour.end
        if hour.quarter or hour.half or hour.unit or self._is_at(hour):
            if len(readings) == 2:
                return self._add(self.unclear, hour.start, hour.end, readings)
            if hour.half or hour.quarter or hour.unit == "uhr":
                return self._add(self.clear, hour.start, hour.end, readings)
        return hour.end

    def _is_at(self, hour: _Hour) -> bool:
        return bool(
            self._before(_AT_BEFORE, hour.start)[0]
        ) and not _PERCENT_BEHIND.match(self._text, hour.end)


def _name(m: re.Match[str]) -> str:
    return " ".join(m["part"].lower().split())


def _range(
    first: _Hour,
    second: _Hour,
    part: tuple[time, time],
    introduced: bool,
    part_behind: bool,
) -> set[time]:
    """Both ends of a range with a part of the day, one of them, or none.

    `introduced`: with "from" or a word like it in front. Without one, "10 to 9 in the morning" is 08:50, and "10 to 4
    in the afternoon" has two meanings. So only digits count then, and only if both hours lie in the part of the day."""
    low, high = part
    starts = {t for t in first.readings() if low <= t <= high}
    # "8 bis 12 Uhr vormittags"
    ends = {
        t
        for t in second.readings()
        if low <= t <= high or (part == _MORNING and t == time(12))
    }
    pairs = [(a, b) for a in starts for b in ends if a < b]
    if pairs and (introduced or (first.in_digits and second.in_digits)):
        return set(pairs[0])
    if not introduced and not first.half:
        return set()
    # The part of the day belongs to the hour next to it. The other end counts if it is clear without it
    near, other = (ends, first) if part_behind else (starts, second)
    if not near:
        return set()
    known = next(iter(near))
    clear = other.as_written()
    in_order = clear and (clear < known if part_behind else clear > known)
    others = [t for t in other.readings() if (t < known if part_behind else t > known)]
    return {known, clear} if clear and in_order and len(others) == 1 else {known}
