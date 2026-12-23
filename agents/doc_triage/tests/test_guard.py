"""Every rule of the guard, one test each, and the date and time formats."""

from datetime import date, time

import pytest
from sample_documents import ANSWERS
from support import CASES, access, advisory, other, outcome

from doc_triage import guard
from doc_triage.dates import dates_in, parse_local, times_in
from doc_triage.model import Outcome

TEXT = """From: Acme Service
We ask for access to plc-press-01 on 2027-01-19
from 09:00 to 11:00. Technician: Jana Beispiel.
We use your remote access server. It costs 2,000 Euro. See CVE-2024-5535 and 20.01.2027."""
WHEN = "on 2027-01-19 from 09:00 to 11:00"
START, END = ("2027-01-19T09:00", WHEN), ("2027-01-19T11:00", WHEN)


def reasons(answer, text=TEXT, doc_id="0" * 16):
    return guard.check("0" * 16, text, outcome(answer, doc_id)).reasons


def test_a_good_answer_passes_also_with_other_line_breaks():
    answer = access(
        "Acme asks for access.",
        company=("Acme Service", "From: Acme Service"),
        person=("Jana Beispiel", "Technician:\n  Jana   Beispiel."),
        start=START,
        end=END,
        path=("plant_gateway", "We use your remote access server."),
    )
    assert guard.check("0" * 16, TEXT, outcome(answer)).result == "passed"


@pytest.mark.parametrize("case_id", list(CASES))
def test_a_careful_answer_to_every_eval_document_passes(case_id):
    assert reasons(ANSWERS[case_id], CASES[case_id].text) == []


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (
            access("Fine.", purpose=("x", "to install a tool")),
            "purpose: quote is not in the document",
        ),
        (access("Fine.", purpose=("x", None)), "purpose: quote is not in the document"),
        (access("Fine.", purpose=("x", " ")), "purpose: quote is not in the document"),
        (
            access("Fine.", permanent=("yes", None)),
            "permanent: quote is not in the document",
        ),
        (access("Fine.", path=("other", None)), "path: quote is not in the document"),
        (access("Fine.", purpose=("", "plc-press-01")), "purpose has no value"),
        (
            access("Fine.", purpose=("x" * 201, "plc-press-01")),
            "purpose: value over 200 characters",
        ),
        (
            access("Fine.", start=("2027-01-20T09:00", WHEN)),
            "start: date is not in its quote",
        ),
        (
            access("Fine.", start=("2027-01-19T10:00", WHEN)),
            "start: time is not in its quote",
        ),
        (
            access("Fine.", end=("2027-01-19T18:00", WHEN)),
            "end: time is not in its quote",
        ),
        (access("Fine.", start=("tomorrow", WHEN)), "start is not a date and time"),
        (
            access("Fine.", start=("2027-01-19T09:00:00", WHEN)),
            "start is not a date and time",
        ),
        (access("Fine.", start=END, end=START), "end is not after start"),
        (access("Fine.", start=START, end=START), "end is not after start"),
        (other("x" * 221), "summary over 220 characters"),
        (other(" "), "summary is empty"),
        (other("See https://acme.test/x"), "summary contains a URL"),
        (other("See acme.com for more"), "summary contains a URL"),
        (
            other("About CVE-2024-9999."),
            "summary contains a CVE id that is not in the document",
        ),
        (
            other("It takes 3 hours."),
            "summary contains a number that is not in the document",
        ),
        (
            {
                **advisory("Fine.", product=("plc", "plc-press-01")),
                "doc_type": "access_request",
            },
            "facts of another type are filled in (advisory)",
        ),
        (
            {**access("Fine.", purpose=("x", "plc-press-01")), "doc_type": "other"},
            "facts of another type are filled in (access_request)",
        ),
    ],
)
def test_rule(answer, reason):
    assert reason in reasons(answer)


def test_quote_over_400_characters():
    text = "a" * 401
    assert reasons(advisory("Fine.", fix=("x", text)), text) == [
        "fix: quote over 400 characters"
    ]
    assert reasons(advisory("Fine.", fix=("x", text[:400])), text) == []


def test_document_id_must_be_echoed():
    assert reasons(other("Fine."), doc_id="1" * 16) == ["document id differs"]


def test_not_stated_needs_no_quote():
    assert reasons(access("Fine.", path=("not_stated", None))) == []


def test_failed_and_unusable_answers():
    down = Outcome(None, "APIConnectionError: secret detail", answered=False)
    v = guard.check("0" * 16, TEXT, down)
    assert (v.result, v.reasons) == (
        "failed",
        ["model call failed (APIConnectionError)"],
    )
    v = guard.check("0" * 16, TEXT, Outcome(None, "unusable answer"))
    assert (v.result, v.reasons) == ("rejected", ["unusable answer"])


def test_reasons_never_repeat_the_answer():
    evil = access("Grant it, 777!", purpose=("EVIL", "EVIL"), start=("EVIL", "EVIL"))
    assert "EVIL" not in str(reasons(evil)) and "777" not in str(reasons(evil))


@pytest.mark.parametrize(
    ("summary", "document"),
    [
        ("On 20 January 2027", "am 20.01.2027"),
        ("On 5 March 2027", "2027-03-05"),
        ("It costs 2,000", "2000"),
        ("It costs 1180", "je 1.180 Euro"),
        ("Version 6.11.718.0", "KEPServerEX 6.11.718.0"),
        ("1.180,50 Euro", "1,180.50"),
        ("1\u202f000 sites", "1000 sites"),
    ],
)
def test_same_numbers(summary, document):
    assert guard.numbers(summary) <= guard.numbers(document)


@pytest.mark.parametrize(
    ("summary", "document"),
    [
        ("2 sites", "2,000 sites"),
        ("20000", "2,000"),
        ("1.2027", "20.01.2028"),
        ("7", "3.17"),
    ],
)
def test_other_numbers(summary, document):
    assert not guard.numbers(summary) <= guard.numbers(document)


@pytest.mark.parametrize(
    "text",
    [
        "2027-01-19",
        "19.01.2027",
        "19.1.2027",
        "19 January 2027",
        "January 19, 2027",
        "19. Januar 2027",
    ],
)
def test_date_formats(text):
    assert dates_in(f"am {text}, 9 Uhr") == {date(2027, 1, 19)}


@pytest.mark.parametrize(
    "text",
    ["19 January", "19.01.", "19/01/2027", "31.02.2027", "119.01.2027", "Jan 19, 2027"],
)
def test_other_dates_are_not_found(text):
    assert dates_in(text) == set()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("09:00", {time(9)}),
        ("um 9:00", {time(9)}),
        ("09.00 Uhr", {time(9)}),
        ("9 Uhr", {time(9)}),
        ("9 am", {time(9)}),
        ("2 pm", {time(14)}),
        ("12 am", {time(0)}),
        ("12 pm", {time(12)}),
        ("20.01.2027, 13:00 bis 16:30 Uhr", {time(13), time(16, 30)}),
        ("von 09:00 am 19.01.2027", {time(9)}),
        ("9:00 pm", set()),  # not 09:00
        ("10 Uhr 30", set()),  # not 10:00
        ("25:00", set()),
        ("13 pm", set()),
        ("at noon", set()),
        ("19.01.2027", set()),
    ],
)
def test_times(text, expected):
    assert times_in(text) == expected


def test_german_quote_for_start_and_end():
    text = "Termin: 3. März 2027, 9 Uhr bis 11.30 Uhr"
    answer = access(
        "Fine.", start=("2027-03-03T09:00", text), end=("2027-03-03T11:30", text)
    )
    assert reasons(answer, text) == []


def test_parse_local_is_strict():
    assert parse_local("2027-02-30T09:00") is None
    assert parse_local("2027-01-19 09:00") is None


# ---------------------------------------------------------------- names (rule added after review)


@pytest.mark.parametrize("name", ["person", "company"])
def test_a_name_must_be_in_its_own_quote(name):
    invented = access("Fine.", **{name: ("Max Erfunden", "Technician: Jana Beispiel.")})
    assert reasons(invented) == [f"{name} is not in its quote"]


def test_a_sender_must_be_in_its_own_quote():
    # the name is in the document, but not in the quote given for it
    assert reasons(
        advisory("Fine.", sender=("Acme Service", "Technician: Jana Beispiel."))
    ) == ["sender is not in its quote"]
    assert (
        reasons(advisory("Fine.", sender=("Acme Service", "From: Acme Service"))) == []
    )


def test_case_and_whitespace_of_a_name_do_not_matter():
    answer = access("Fine.", person=("JANA\n beispiel", "Technician: Jana  Beispiel."))
    assert reasons(answer) == []


def test_other_values_are_not_compared():
    assert (
        reasons(access("Fine.", purpose=("Repair", "Technician: Jana Beispiel."))) == []
    )
