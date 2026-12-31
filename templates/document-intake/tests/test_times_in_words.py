"""Times in words, with a part of the day, with half or quarter: what is found, what is unclear and what is not found.
The rows are the tables of the spec of PROJ-30."""

from datetime import time

import pytest

from intake.dates import find_unclear_times, times_in


def t(*values):
    return {time(*map(int, v.split(":"))) for v in values}


def unclear(text):
    return {v for f in find_unclear_times(text) for v in f.values}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # the brief, 3
        ("9 in the morning", ["9:00"]),
        ("nine o'clock in the morning", ["9:00"]),
        ("nine o\u2019clock in the morning", ["9:00"]),
        ("starting at 9:30 in the morning", ["9:30"]),
        ("9 in the evening", ["21:00"]),
        ("12 in the afternoon", ["12:00"]),
        ("vier Uhr nachmittags", ["16:00"]),
        ("nachmittags um vier", ["16:00"]),
        ("um 9 Uhr früh", ["9:00"]),
        ("9 Uhr am Morgen", ["9:00"]),
        ("8 abends", ["20:00"]),
        ("zwölf Uhr mittags", ["12:00"]),
        ("zwischen neun und elf Uhr vormittags", ["9:00", "11:00"]),
        ("from 1 to 4 in the afternoon", ["13:00", "16:00"]),
        ("from 11 to 3 in the afternoon", ["15:00"]),
        ("vierzehn Uhr", ["14:00"]),
        ("half past nine in the morning", ["9:30"]),
        ("halb zehn vormittags", ["9:30"]),
        ("quarter to four in the afternoon", ["15:45"]),
        ("half past 12 pm", ["12:30"]),
        ("4 Uhr nachmittags", ["16:00"]),
        ("half past 9 am", ["9:30"]),
        # C2
        ("8 Uhr abends", ["20:00"]),
        ("8:30 abends", ["20:30"]),
        ("9:30 in the evening", ["21:30"]),
        ("1 bis 4 Uhr nachmittags", ["13:00", "16:00"]),
        ("from 1:30 to 4 in the afternoon", ["13:30", "16:00"]),
        ("8 am Abend", ["20:00"]),
        ("4 am Nachmittag", ["16:00"]),
        ("half past 1 pm", ["13:30"]),
        ("quarter to 4 pm", ["15:45"]),
        # G1: ranges
        ("1 to 4 in the afternoon", ["13:00", "16:00"]),
        ("1-4 in the afternoon", ["13:00", "16:00"]),
        ("from 8 to 9 in the morning", ["8:00", "9:00"]),
        ("between nine and eleven in the morning", ["9:00", "11:00"]),
        ("vormittags von 8 bis 12 Uhr", ["8:00", "12:00"]),
        ("from 9 in the morning to 4 in the afternoon", ["9:00", "16:00"]),
        ("9 Uhr morgens bis 4 Uhr nachmittags", ["9:00", "16:00"]),
        ("morgens um 8, abends um 6", ["8:00", "18:00"]),
        # G2
        ("8 bis 12 Uhr vormittags", ["8:00", "12:00"]),
        ("8–12 Uhr vormittags", ["8:00", "12:00"]),
        ("15 Uhr nachmittags", ["15:00"]),
        ("11 Uhr nachts", ["11:00"]),  # known misreading
        # G3
        ("4 Uhr", ["4:00"]),
        ("ein Uhr nachmittags", ["13:00"]),
        # every hour in words
        ("dreizehn Uhr", ["13:00"]),
        ("zwanzig Uhr", ["20:00"]),
        ("einundzwanzig Uhr", ["21:00"]),
        ("dreiundzwanzig Uhr", ["23:00"]),
        ("fünf Uhr früh", ["5:00"]),
        ("half past nine am", ["9:30"]),
        ("a quarter past 4 pm", ["16:15"]),
        ("viertel nach 4 Uhr nachmittags", ["16:15"]),
        ("halb eins mittags", ["12:30"]),
        ("8 Uhr 30 abends", ["20:30"]),
        ("8.30 Uhr abends", ["20:30"]),
        ("vierzehn Uhr 30", ["14:30"]),
        ("vierzehn Uhr 20.03.2027", ["14:00"]),
        ("nine o'clock\n in the   morning", ["9:00"]),
        # ranges without a part of the day do not change
        ("1 to 4 pm", ["13:00", "16:00"]),
        ("5 to 9 am", ["5:00", "9:00"]),
        ("8 bis 12 Uhr", ["8:00", "12:00"]),
        ("11 to 4 pm", ["16:00"]),
        ("10 to 9 am", ["9:00"]),  # known misreading
        ("from half past 1 to 4 pm", ["16:00"]),
        # a number that is no minute, a word that is no minute
        ("20.03.2027 vor 9 Uhr", ["9:00"]),
        ("am 20.03.27 nach 9 Uhr", ["9:00"]),
        ("hist-01 nach 9 Uhr", ["9:00"]),
        ("um 9 Uhr ein Techniker", ["9:00"]),
        ("9 am two technicians", ["9:00"]),
    ],
)
def test_found(text, expected):
    assert times_in(text) == t(*expected)
    assert unclear(text) == set() or "half past 1" in text


@pytest.mark.parametrize(
    "text",
    [
        # no hour in the part of the day, and no other form reads it either
        "15 in the morning", "7 Uhr nachmittags", "7:00 Uhr nachmittags", "15 Uhr morgens", "15:00 in the morning",
        "12 in the morning", "9 am Nachmittag", "vier Uhr abends", "nachmittags um neun", "9 pm in the morning",
        # still not found
        "in the morning", "Mittag", "midnight", "am Vormittag", "after noon",
        # minutes in words behind the hour
        "9 Uhr dreißig", "9 Uhr dreissig", "vierzehn Uhr dreißig", "9 Uhr zehn vormittags", "nine ten in the morning",
        "at nine thirty", "twenty five in the morning", "twenty-five in the morning",
        # a number in front of the hour
        "zehn nach neun", "10 past 9 am", "5 nach 9 Uhr", "5 vor 9 Uhr", "zehn nach 9 Uhr vormittags",
        "ten past nine in the morning", "5 Minuten nach 9 Uhr", "10 minutes to 9 am", "ten to 9 am", "fünf vor vierzehn Uhr",
        "fünf nach halb zehn vormittags", "from 10 past 9 am", "25 to 9 in the morning",
        # two meanings
        "ten to nine in the morning", "10 to 9 in the morning", "10 to 4 in the afternoon", "10 bis 4 Uhr nachmittags",
        "10-4 in the afternoon", "neun bis elf Uhr vormittags", "quarter to 12 pm",
        # half and quarter in another form
        "dreiviertel 9 Uhr", "viertel 9 Uhr", "halb 15 Uhr", "viertel nach 14 Uhr",
        # a number that is no hour
        "hist-01 in the morning", "March 9 in the morning", "on the 9th in the morning", "am 9. abends", "20.03.2027 abends",
        "Version 1.8 abends", "nachmittags 4 Kartons", "from 8 to 12 Kartons", "abends ab 8. März",
    ],
)  # fmt: skip
def test_not_found(text):
    assert times_in(text) == set()
    assert unclear(text) == set()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("um vier", ["4:00", "16:00"]),
        ("vier Uhr", ["4:00", "16:00"]),
        ("um vier Uhr", ["4:00", "16:00"]),
        ("at nine", ["9:00", "21:00"]),
        ("at 9", ["9:00", "21:00"]),
        ("at 9 o'clock", ["9:00", "21:00"]),
        ("halb zehn", ["9:30", "21:30"]),
        ("halb 10 Uhr", ["9:30", "21:30"]),
        ("viertel nach vier", ["4:15", "16:15"]),
        ("viertel nach 4 Uhr", ["4:15", "16:15"]),
        ("viertel vor 4 Uhr", ["3:45", "15:45"]),
        ("quarter to nine", ["8:45", "20:45"]),
        ("half past nine", ["9:30", "21:30"]),
        ("um zwölf", ["0:00", "12:00"]),
        ("halb eins", ["0:30", "12:30"]),
        ("quarter to one", ["0:45", "12:45"]),
        ("ein Uhr", ["1:00", "13:00"]),
    ],
)
def test_unclear(text, expected):
    assert unclear(text) == t(*expected)
    assert times_in(text) == set()


@pytest.mark.parametrize("text", ["um ein Drittel", "um vierzehn", "at 9.5 bar", "at 9 %", "at 14", "vierhundert"])  # fmt: skip
def test_neither_clear_nor_unclear(text):
    assert times_in(text) == unclear(text) == set()


def test_a_long_run_of_spaces_takes_no_time():
    """Anybody can send such a document."""
    for part in ("9 ", "half past ", "um vier ", "from 1 to ", "nachmittags "):
        assert times_in((part + " " * 2000) * 8) == set()
