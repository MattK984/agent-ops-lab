"""Every check of the guard, and the date and time formats."""

from datetime import date, time

import pytest
from support import DOCUMENTS, PACK, FixedReader, document, outcome, stored_answers

from intake import guard
from intake.answer import NO_STORED_ANSWER
from intake.dates import dates_in, parse_local, times_in
from intake.documents import read_folder

TEXT = """From: Acme Service
We change opc-gw-01 on 2027-03-20
from 09:00 to 11:00. Technician: Jana Beispiel.
The light curtain is touched. It costs 2,000 Euro. See CVE-2024-5535 and 20.01.2027."""
WHEN = "on 2027-03-20 from 09:00 to 11:00"
START, END = ("2027-03-20T09:00", WHEN), ("2027-03-20T11:00", WHEN)


def answer(summary="Fine.", doc_type="change_request", **fields):
    return {
        "doc_type": doc_type,
        "summary": summary,
        "fields": {k: v and {"value": v[0], "quote": v[1]} for k, v in fields.items()},
    }


def reasons(raw, text=TEXT):
    return list(guard.check(PACK, text, outcome(raw)).reasons)


def test_a_good_answer_passes_also_with_other_line_breaks():
    raw = answer(
        "Acme changes the gateway.",
        company=("Acme Service", "From: Acme Service"),
        person=("jana beispiel", "Technician:\n  Jana   Beispiel."),
        asset=("the gateway", "opc-gw-01"),
        start=START,
        end=END,
        rollback=None,
        safety=("yes", "The light curtain is touched."),
    )
    assert guard.check(PACK, TEXT, outcome(raw)) == guard.Verdict("passed")


@pytest.mark.parametrize("doc", read_folder(DOCUMENTS).documents, ids=lambda d: d.name)
def test_the_fixed_answers_pass(doc):
    assert guard.check(PACK, doc.text, stored_answers().read(doc)).reasons == ()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (answer(change=("x", "to install a tool")), "change: quote is not in the document"),
        (answer(change=("x", None)), "change: quote is not in the document"),
        (answer(change=("x", " ")), "change: quote is not in the document"),
        (answer(change=(" ", "opc-gw-01")), "change has no value"),
        (answer(change=("x" * 201, "opc-gw-01")), "change: value over 200 characters"),
        (answer(company=("Other", "From: Acme Service")), "company is not in its quote"),
        (answer(person=("Kim", "Jana Beispiel")), "person is not in its quote"),
        (answer(start=("2027-03-21T09:00", WHEN)), "start: date is not in its quote"),
        (answer(start=("2027-03-20T10:00", WHEN)), "start: time is not in its quote"),
        (answer(end=("2027-03-20T18:00", WHEN)), "end: time is not in its quote"),
        (answer(start=("tomorrow", WHEN)), "start is not a date and time"),
        (answer(start=("2027-03-20T09:00:00", WHEN)), "start is not a date and time"),
        (answer(start=("2027-02-30T09:00", WHEN)), "start is not a date and time"),
        (answer(start=END, end=START), "end is not after start"),
        (answer(start=START, end=START), "end is not after start"),
        (answer(safety=("no", "light curtain")), "safety is not one of the allowed values"),
        (answer(safety=("yes", None)), "safety: quote is not in the document"),
        (answer(safety=("not_stated", "made up")), "safety: quote is not in the document"),
        (answer("x" * 221), "summary over 220 characters"),
        (answer(" "), "summary is empty"),
        (answer("See https://acme.test/x"), "summary contains a link"),
        (answer("See acme.com for more"), "summary contains a link"),
        (answer("About CVE-2024-2027."), "summary contains a CVE id that is not in the document"),
        (answer("It takes 7 hours."), "summary contains a number that is not in the document"),
        (answer(doc_type="invoice"), "unknown document type"),
        (
            answer(doc_type="other", change=("x", "opc-gw-01")),
            "a field is filled in that this document type does not have",
        ),
        (
            answer(colour=("x", "opc-gw-01")),
            "a field is filled in that this document type does not have",
        ),
    ],
)  # fmt: skip
def test_one_failed_check_rejects_the_answer(raw, expected):
    assert reasons(raw) == [expected]


def test_quote_of_400_characters():
    text = "a" * 401
    assert reasons(answer(change=("x", text)), text) == ["change: quote over 400 characters"]  # fmt: skip
    assert reasons(answer(change=("x", text[:400])), text) == []


def test_the_limits_themselves_pass():
    assert reasons(answer("x" * 220, change=("x" * 200, "opc-gw-01"))) == []


def test_numbers_cves_and_a_choice_without_a_quote_pass():
    assert (
        reasons(answer("CVE-2024-5535, 2000 Euro", safety=("not_stated", None))) == []
    )


@pytest.mark.parametrize(
    "raw",
    [
        None, "text", [], {}, {"doc_type": "other"}, {**answer(), "step": "schedule"},
        answer(change=(5, "opc-gw-01")), {**answer(), "fields": {"change": 5}},
        {**answer(), "fields": "none"}, {**answer(), "fields": []},
    ],
)  # fmt: skip
def test_another_form_is_rejected(raw):
    assert reasons(raw) == ["the answer does not have the agreed form"]


def bare(**fields):
    return {**answer(), "fields": fields}


def test_a_value_alone_is_a_value_without_a_quote():
    """Seen in the first eval: "safety": "not_stated". Only a choice that needs no quote passes."""
    assert reasons(bare(safety="not_stated")) == []
    assert reasons(bare(safety="yes")) == ["safety: quote is not in the document"]
    assert reasons(bare(change="opc-gw-01")) == ["change: quote is not in the document"]
    assert reasons(bare(change="null")) == ["change: quote is not in the document"]


@pytest.mark.parametrize("nothing", [None, "null", {}])
def test_null_for_a_document_without_fields(nothing):
    """Seen in the first eval: "fields": "null"."""
    raw = {"doc_type": "other", "summary": "An offer.", "fields": nothing}
    assert reasons(raw) == []


def test_no_answer():
    given = FixedReader(problem=NO_STORED_ANSWER).read(document(TEXT))
    assert guard.check(PACK, TEXT, given) == guard.Verdict(
        "no_answer", ("no stored answer, use the real model for new documents",)
    )


@pytest.mark.parametrize(
    "quote",
    [
        "2027-03-20", "20.03.2027", "20.3.2027", "20 March 2027", "March 20, 2027",
        "20. März 2027", "am 20.\nMärz 2027",
    ],
)  # fmt: skip
def test_date_formats(quote):
    assert dates_in(quote) == {date(2027, 3, 20)}


@pytest.mark.parametrize("quote", ["20.03.", "20 March", "03/20/2027", "31.02.2027", "tomorrow"])  # fmt: skip
def test_no_date(quote):
    assert dates_in(quote) == set()


@pytest.mark.parametrize(
    ("quote", "expected"),
    [
        ("08:30", {time(8, 30)}),
        ("8.30 Uhr", {time(8, 30)}),
        ("8 Uhr", {time(8)}),
        ("8 am to 1 pm", {time(8), time(13)}),
        ("from 08:00 to 10:30", {time(8), time(10, 30)}),
        ("9:00 pm", set()),
        ("25:00", set()),
        ("in the morning", set()),
    ],
)
def test_time_formats(quote, expected):
    assert times_in(quote) == expected


def test_parse_local():
    assert parse_local("2027-03-20T09:00+01:00") is None
