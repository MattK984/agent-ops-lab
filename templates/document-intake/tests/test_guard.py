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


def two_quotes(value, quote, date_quote):
    """A time of day in one passage, its date in another."""
    return {"value": value, "quote": quote, "date_quote": date_quote}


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


# ---------------------------------------------------------------- two passages for a time

APART = """Our letter of 24 February 2027.
We come on the 20th of March 2027 and change hist-01.
The work starts at 9:00 and ends at 1:30 pm. On 21 March 2027 at 10:00 we call you. Nothing else."""
THE_DATE, THE_TIME = "on the 20th of March 2027", "starts at 9:00 and ends at 1:30 pm"


@pytest.mark.parametrize(
    ("value", "quote", "date_quote", "expected"),
    [
        ("2027-03-20T09:00", THE_TIME, THE_DATE, []),
        ("2027-03-20T09:00", THE_TIME, "on  the 20th\nof March 2027", []),
        ("2027-03-21T10:00", "21 March 2027 at 10:00", "21 March 2027 at 10:00", []),
        # the date is invented: in the value only, in both, with a passage that has none
        ("2027-03-22T09:00", THE_TIME, THE_DATE, ["start: date is not in its date quote"]),
        ("2027-03-22T09:00", THE_TIME, "on 22 March 2027", ["start: date quote is not in the document"]),
        ("2027-03-22T09:00", THE_TIME, "Nothing else.", ["start: date is not in its date quote"]),
        ("2027-03-22T09:00", THE_TIME, None, ["start: date is not in its quote"]),
        # a date of the document, but not the one of the value
        ("2027-03-20T09:00", THE_TIME, "24 February 2027", ["start: date is not in its date quote"]),
        ("2027-03-20T10:00", "21 March 2027 at 10:00", THE_DATE, ["start: the quote has another date"]),
        # the time is invented
        ("2027-03-20T08:00", THE_TIME, THE_DATE, ["start: time is not in its quote"]),
        ("2027-03-20T01:30", THE_TIME, THE_DATE, ["start: time is not in its quote"]),
        ("2027-03-20T08:00", "at 08:00", THE_DATE, ["start: quote is not in the document"]),
        # without the second passage as before
        ("2027-03-20T09:00", THE_TIME, None, ["start: date is not in its quote"]),
        ("2027-03-21T10:00", "21 March 2027 at 10:00", None, []),
        # an empty one is given, so it is checked
        ("2027-03-21T10:00", "21 March 2027 at 10:00", " ",
         ["start: date quote is not in the document", "start: date is not in its date quote"]),
        # every reason is named
        ("2027-03-22T08:00", THE_TIME, "24 February 2027",
         ["start: date is not in its date quote", "start: time is not in its quote"]),
        ("tomorrow", THE_TIME, "made up", ["start: date quote is not in the document", "start is not a date and time"]),
    ],
)  # fmt: skip
def test_the_date_in_a_passage_of_its_own(value, quote, date_quote, expected):
    raw = {**answer(), "fields": {"start": two_quotes(value, quote, date_quote)}}
    assert reasons(raw, APART) == expected


def test_two_times_can_share_both_passages():
    fields = {
        "start": two_quotes("2027-03-20T09:00", THE_TIME, THE_DATE),
        "end": two_quotes("2027-03-20T13:30", THE_TIME, THE_DATE),
    }
    assert reasons({**answer(), "fields": fields}, APART) == []


def test_the_quote_may_have_several_dates():
    text = "On 20 March 2027 or 21 March 2027 at 10:00."
    raw = {**answer(), "fields": {"start": two_quotes("2027-03-20T10:00", text, "On 20 March 2027")}}  # fmt: skip
    assert reasons(raw, text) == []


@pytest.mark.parametrize("name", ["change", "company", "safety"])
def test_a_date_quote_belongs_to_a_time_only(name):
    text = "yes, 20 March 2027"
    raw = {**answer(), "fields": {name: two_quotes("yes", text, text)}}
    assert reasons(raw, text) == [f"{name} has a date quote but is not a time"]


def test_date_quote_of_400_characters():
    for length, expected in ((400, []), (401, ["start: date quote over 400 characters"])):  # fmt: skip
        date_quote = "on 20 March 2027".ljust(length, "x")
        text = f"At 09:00. {date_quote}"
        raw = {**answer(), "fields": {"start": two_quotes("2027-03-20T09:00", "At 09:00.", date_quote)}}  # fmt: skip
        assert len(date_quote) == length and reasons(raw, text) == expected


# ---------------------------------------------------------------- dates and times in the summary

NUMBER = ["summary contains a number that is not in the document"]


@pytest.mark.parametrize(
    ("text", "summary", "expected"),
    [
        ("Am 20. März 2027", "Planned for 2027-03-20.", []),
        ("on 20 March 2027", "Planned for 20.03.2027.", []),
        ("Am 20. März 2027", "Planned for 2027-03-21.", NUMBER),
        ("Am 20. März 2027", "Planned for 2027-04-20.", NUMBER),
        ("Am 20. März 2027", "Planned for 2027-03-20, 7 people.", NUMBER),
        ("Am 20. März 2027", "Planned for 2027-03-20 and 2027-03-21.", NUMBER),
        ("Am 20.03.", "Planned for 2027-03-20.", NUMBER),
        ("1 pm", "It starts at 13:00.", []),
        ("8 Uhr", "It starts at 08:00.", []),
        ("1 pm", "It starts at 14:00.", NUMBER),
        ("1 pm", "It starts at 13:30.", NUMBER),
        ("1 pm", "It starts at 13:00 and takes 13 hours.", NUMBER),
        ("20 March 2027, 1 pm", "It starts at 2027-03-20T13:00.", []),
        ("20 March 2027, 1 pm", "It starts at 2027-03-20T14:00.", NUMBER),
        ("20 March 2027, 1 pm", "It starts at 2027-03-21T13:00.", NUMBER),
        # a range counts as a whole
        ("29./30. Mai 2027", "From 2027-05-29 to 2027-05-30.", []),
        ("on 2027-05-29 and 2027-05-30", "On 29-30 May 2027.", []),
        ("on 2027-05-30", "On 28-30 May 2027.", NUMBER),
        ("on 2027-05-30", "On 31 to 30 May 2027.", NUMBER),
        ("13:00 to 16:00", "From 1 to 4 pm.", []),
        ("16:00", "From 1 to 4 pm.", NUMBER),
        ("16:00", "From 11 to 4 pm.", NUMBER),
        # what stands next to a date does not grow together
        ("20 March 2027, 5 and 000", "5 2027-03-20 000", []),
        ("20 March 2027, 5000", "5.2027-03-20.000", NUMBER),
    ],
)  # fmt: skip
def test_dates_and_times_in_the_summary(text, summary, expected):
    assert reasons(answer(summary), text) == expected


def test_a_cve_id_in_the_summary_is_still_checked():
    text = "CVE-2024-5535 on 20 March 2027"
    assert reasons(answer("CVE-2027-0320 on 2027-03-20."), text) == [
        "summary contains a CVE id that is not in the document",
        *NUMBER,
    ]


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
        ("9:00 pm", {time(21)}),
        ("25:00", set()),
        ("in the morning", set()),
    ],
)
def test_time_formats(quote, expected):
    assert times_in(quote) == expected


def test_parse_local():
    assert parse_local("2027-03-20T09:00+01:00") is None
