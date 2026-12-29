"""The closed list of date and time forms: every form that is found, and what is not found on purpose."""

from datetime import date, time

import pytest

from intake.dates import dates_in, times_in

DAY = {date(2027, 3, 20)}
BOTH = {date(2027, 5, 29), date(2027, 5, 30)}


@pytest.mark.parametrize(
    "text",
    [
        "20th of March 2027", "20th March, 2027", "20 of March 2027", "March 20th, 2027", "March 20 2027",
        "20 Mar 2027", "20 Mar. 2027", "Mar. 20, 2027", "Mar 20 2027",
        "20. Mrz. 2027", "20. Mrz 2027", "20. Mär. 2027", "20.März 2027", "20. 3. 2027", "20.03.27",
        "am 20.03.27.", "on the 20th\nof  March 2027",
    ],
)  # fmt: skip
def test_new_forms_of_one_date(text):
    assert dates_in(text) == DAY


@pytest.mark.parametrize(
    ("names", "form"),
    [
        ("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", "{} 2, 2027"),
        ("Jan Feb Mar Apr May Jun Jul Aug Sept Oct Nov Dec", "2 {}. 2027"),
        ("Jan Feb Mär Apr Mai Jun Jul Aug Sep Okt Nov Dez", "2. {} 2027"),
        ("Jan Feb Mrz Apr Mai Jun Jul Aug Sept Okt Nov Dez", "2. {}. 2027"),
    ],
)
def test_every_short_month(names, form):
    found = [dates_in(form.format(name)) for name in names.split()]
    assert found == [{date(2027, month, 2)} for month in range(1, 13)]


@pytest.mark.parametrize(
    "text",
    [
        "29./30. Mai 2027", "29. bis 30. Mai 2027", "vom 29. bis zum 30. Mai 2027", "29 and 30 May 2027",
        "29–30 May 2027", "29-30 May 2027", "29th to 30th of May 2027", "May 29-30, 2027", "29.05. bis 30.05.2027",
        "29 May to 30 May 2027", "29.05.2027 bis 30.05.2027",
    ],
)  # fmt: skip
def test_a_range_gives_both_dates(text):
    assert dates_in(text) == BOTH


@pytest.mark.parametrize(
    "text",
    [
        "20.03.", "20 March", "the 20th of March", "29. bis 30. Mai", "20/03/2027", "03/20/2027", "31.02.2027",
        "31 February 2027", "31 to 30 May", "Version 6.11.718.0", "10.0.3.27", "10.3.27.5", "12 bis 18 Stück",
    ],
)  # fmt: skip
def test_no_date(text):
    assert dates_in(text) == set()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("31 to 30 May 2027", date(2027, 5, 30)),
        ("30 December to 2 January 2028", date(2028, 1, 2)),
        ("31.05. bis 30.05.2027", date(2027, 5, 30)),
        ("31 February to 3 March 2027", date(2027, 3, 3)),
        ("29 until 30 May 2027", date(2027, 5, 30)),  # not a word of the list
    ],
)
def test_only_the_second_date(text, expected):
    assert dates_in(text) == {expected}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("9:00 pm", {time(21)}),
        ("1:30 pm", {time(13, 30)}),
        ("1.30pm", {time(13, 30)}),
        ("1pm", {time(13)}),
        ("1 p.m.", {time(13)}),
        ("9 a.m.", {time(9)}),
        ("9:15 am", {time(9, 15)}),
        ("12:30 am", {time(0, 30)}),
        ("12 am", {time(0)}),
        ("12:30 pm", {time(12, 30)}),
        ("1 to 4 pm", {time(13), time(16)}),
        ("9-11 am", {time(9), time(11)}),
        ("1:30 to 4 pm", {time(13, 30), time(16)}),
        ("11:30 to 4 pm", {time(11, 30), time(16)}),
        ("9:00 to 1:30 pm", {time(9), time(13, 30)}),
        ("11 to 4 pm", {time(16)}),
        ("11 am to 4 pm", {time(11), time(16)}),
        ("1 until 4 pm", {time(16)}),
        ("8 bis 12 Uhr", {time(8), time(12)}),
        ("8-12 Uhr", {time(8), time(12)}),
        ("8.30 bis 12.30 Uhr", {time(8, 30), time(12, 30)}),
        ("22 bis 6 Uhr", {time(22), time(6)}),
        ("10 Uhr 30", {time(10, 30)}),
        ("10 Uhr 15 bis 12 Uhr", {time(10, 15), time(12)}),
        ("noon", {time(12)}),
        ("8 Uhr bis 14 Uhr", {time(8), time(14)}),
    ],
)
def test_new_forms_of_a_time(text, expected):
    assert times_in(text) == expected


@pytest.mark.parametrize(
    ("text", "hours"),
    [
        ("14 Uhr 20.03.2027", {14}),
        ("14 Uhr 20 March 2027", {14}),
        ("14 Uhr 20. März", {14}),
        ("8 bis 12 Uhr 20.03.2027", {8, 12}),
        ("8 bis 12 Uhr 29./30. Mai 2027", {8, 12}),
        ("2027-03-10 - 4 pm", {16}),
    ],
)
def test_the_day_after_a_time_is_no_minute(text, hours):
    assert times_in(text) == {time(h) for h in hours}


def test_date_and_time_in_one_passage():
    assert dates_in("14 Uhr 20.03.2027") == DAY


@pytest.mark.parametrize(
    "text",
    [
        "25:00", "13 pm", "9:75 pm", "10 Uhr 75", "in the morning", "in the afternoon", "after noon", "after\n noon",
        "Mittag", "midnight", "half past nine", "12 bis 18 Stück", "Version 6.11.718.0", "20.03.2027",
    ],
)  # fmt: skip
def test_no_time(text):
    assert times_in(text) == set()


@pytest.mark.parametrize(
    "day", ["20.03.2027", "20. März", "20. Mrz. 2027", "Samstag", "Sa. 20.03.", "Montagmorgen"]
)  # fmt: skip
def test_a_german_am_is_no_half_of_the_day(day):
    """ "am 20.03." means "on March 20"."""
    assert times_in(f"von 08:00 bis 12:30 am {day}") == {time(8)}
    assert times_in(f"von 08:00 bis 09:30 am {day}") == {time(8), time(9, 30)}
    assert times_in(f"8 bis 12 am {day}") == set()


def test_an_hour_other_than_12_is_the_same_in_both_languages():
    assert times_in("8 am 20.03.2027") == {time(8)}
    assert times_in("12 am 20.03.2027") == set()


def test_a_time_right_behind_a_day_is_no_year():
    assert (dates_in("20.03.08:00"), times_in("20.03.08:00")) == (set(), {time(8)})


def test_an_english_am_before_a_date():
    assert times_in("12:30 am, 20 March 2027") == {time(0, 30)}
    assert times_in("12:30 am 20 March 2027") == {time(0, 30)}


def test_two_known_misreadings():
    """The text does not tell them apart from "20.03.27" and "10 Uhr 30"."""
    assert dates_in("Version 2.4.27") == {date(2027, 4, 2)}
    assert times_in("8 Uhr 30 Kartons") == {time(8, 30)}


def test_an_odd_letter_in_a_month_is_no_error():
    """Without regard to case, "ſ" counts as an s."""
    assert dates_in("2 Auguſt 2027") == dates_in("2. Auguſt 2027") == set()
