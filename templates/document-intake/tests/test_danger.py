"""Two checks for danger that don't know each other: the answer of the model and a word list. Neither silence nor a
doubt counts as safe. All texts are made up."""

import sys
from dataclasses import replace

import pytest
from support import (
    CLOCK,
    PACK,
    FixedReader,
    document,
    folder_with,
    outcome,
    run_folder,
    signed_in,
)
from test_rules import render, request

from intake import audit, guard, rules
from intake.answer import StoredAnswers
from intake.mode import DEMO
from intake.pack import with_seen_cases
from intake.scoring import load_cases
from intake.store import MemoryStore

YES = "The change may affect how people are protected"
UNCLEAR = "It is unclear whether the change affects how people are protected"
NOT_ANSWERED = "Whether the change affects how people are protected was not answered"
WORDS = "The document speaks of people at a machine or of less protection: "
REMARK = "Everything else stays."
TEXT = f"""company: Acme Service
person: Jana Beispiel
asset: hist-01
start: 2027-03-20 08:00
end: 2027-03-20 12:00
rollback: we restore the backup
{REMARK}"""


def raw(safety=..., doc_type="change_request", **changes):
    """A complete answer to TEXT, with this answer to the question about safety, or without any."""
    line = {k: v for k, v in (x.split(": ", 1) for x in TEXT.splitlines()[:-1])}
    fields = {
        k: {"value": v.replace(" ", "T") if k in ("start", "end") else v, "quote": f"{k}: {v}"}
        for k, v in line.items()
    }  # fmt: skip
    fields["change"] = {"value": "x", "quote": "asset: hist-01"}
    if doc_type != "change_request":
        fields = {}
    if safety is not ...:
        fields["safety"] = safety
    return {"doc_type": doc_type, "summary": "Fine.", "fields": fields | changes}


def said(value, quote=REMARK):
    return {"value": value, "quote": quote}


def proposal(given, text=TEXT, tmp_path=None):
    store = MemoryStore()
    run_folder(store, folder_with(tmp_path / "in", {"a.txt": text}), FixedReader(given))
    return store, store.proposals()[0]


# ---------------------------------------------------------------- the answer of the model


@pytest.mark.parametrize(
    ("safety", "step", "reasons"),
    [
        (said("not_stated", None), "schedule", ["The request is complete and fits every window"]),
        ("not_stated", "schedule", ["The request is complete and fits every window"]),
        (said("not_stated"), "schedule", ["The request is complete and fits every window"]),
        (said("yes"), "escalate", [YES]),
        (said("unclear"), "escalate", [UNCLEAR]),
        (None, "escalate", [NOT_ANSWERED]),
        (..., "escalate", [NOT_ANSWERED]),
        # rejected, so a person gets the document
        (said("yes", None), "by_hand", ["The guard rejected the answer: safety: quote is not in the document"]),
        (said("unclear", None), "by_hand", ["The guard rejected the answer: safety: quote is not in the document"]),
        ("unclear", "by_hand", ["The guard rejected the answer: safety: quote is not in the document"]),
        (said("no"), "by_hand", ["The guard rejected the answer: safety is not one of the allowed values"]),
    ],
)  # fmt: skip
def test_the_answer_about_safety(safety, step, reasons, tmp_path):
    p = proposal(raw(safety), tmp_path=tmp_path)[1]
    assert (p.next_step, [h["text"] for h in p.facts["hits"]]) == (step, reasons)


@pytest.mark.parametrize(
    "given",
    [
        raw(), raw(None), {**raw(), "fields": {k: v for k, v in raw()["fields"].items() if k != "rollback"}},
        raw(change=None), raw(vendor_release=said("x")), raw(doc_type="other"), {**raw(), "summary": "7 people."},
    ],
)  # fmt: skip
def test_a_request_without_an_answer_about_safety_is_never_scheduled(given, tmp_path):
    assert proposal(given, tmp_path=tmp_path)[1].next_step != "schedule"


@pytest.mark.parametrize(
    ("safety", "expected"),
    [
        (said("not_stated", None), "passed"),
        ("not_stated", "passed"),
        (said("not_stated", "made up"), "passed"),  # ignored, also with a quote
        (None, "passed"),
        (..., "passed"),
        (said("yes"), "rejected"),
        (said("unclear"), "rejected"),
        (said("no"), "rejected"),
    ],
)
def test_another_document_type_does_not_have_the_field(safety, expected, tmp_path):
    given = raw(safety, "other")
    verdict = guard.check(PACK, TEXT, outcome(given))
    assert verdict.result == expected
    if expected == "rejected":
        assert verdict.reasons == ("a field is filled in that this document type does not have",)  # fmt: skip
    p = proposal(given, tmp_path=tmp_path)[1]
    assert (p.next_step, p.facts["fields"]) == ("by_hand", {})


@pytest.mark.parametrize(
    "given",
    [
        raw(said("yes", None)),
        raw(said("unclear", None)),
        raw(said("yes"), "other"),
        raw(None, "other"),
        {**raw(said("yes")), "summary": "It takes 7 hours."},
    ],
)
def test_a_rejected_answer_goes_to_a_person_whatever_the_document_says(given, tmp_path):
    """C1: "each one alone is enough" holds for an accepted answer. A person gets the document either way."""
    text = f"{TEXT}\nSomebody leans into the machine near the light curtain."
    assert proposal(given, text, tmp_path)[1].next_step == "by_hand"


# ---------------------------------------------------------------- the word list

HITS = [
    "somebody reaches into it", "he is leaning in", "they climb inside", "crawling into the cell",
    "nobody should put a hand in", "sticking their fingers in", "with fingers inside", "an arm gets caught",
    "opens the cover", "lift the front guard", "removing a hood", "with the gate open", "with a cover off",
    "nobody was injured", "it could crush a foot", "we bypass the contact",
    "the conveyor no longer stops", "the press keeps running", "the machine carries on moving", "without warning",
    "without any prior warning", "beim Hineingreifen", "wer hineingefasst hat", "ohne reinzulangen",
    "in die laufende Maschine greifen", "in der Zelle klettern", "die Hand noch in der Presse", "Finger dazwischen",
    "die Haube offen", "Klappe wird geöffnet", "Schutzgitter abnehmen", "bei offener Tür", "geöffnete Verkleidung",
    "Verletzungsgefahr", "jemand wird eingeklemmt", "die Quetschstelle", "den Kontakt überbrücken",
    "die Presse stoppt beim Eingriff nicht mehr sofort und die Maschine soll nicht mehr sofort stoppen",
    "das Band hält dann nicht mehr", "die Anlage steht nicht mehr", "ohne Vorwarnung", "ohne Warnung",
    # G10
    "jemand greift in die Maschine", "Greift jemand hinein, läuft sie weiter", "the cover is removed",
    "the press does not stop", "Die Presse stoppt nicht", "while the guard is still open",
    # written in another way
    "REACHES\nINTO", "hin\u00adein\u00adgreifen", "the press doesn\u2019t stop",
]  # fmt: skip


@pytest.mark.parametrize("text", HITS)
def test_a_word_of_the_list_is_enough_for_an_escalation(text):
    result = request(note=text)[1]
    assert result.step == "escalate"
    assert [h.rule for h in result.hits] == ["E2"]
    assert result.hits[0].text.startswith(f'{WORDS}"')
    assert result.open_points == ()


def test_every_pattern_of_the_list_has_a_hit():
    """22 patterns, and each of them is needed for one of the texts above."""
    module = sys.modules["intake_pack_change_request"]
    texts = [module.plain(t) for t in HITS]
    assert len(module.DANGER_WORDS) == 22
    for pattern in module.DANGER_WORDS:
        assert any(pattern.search(t) for t in texts), pattern.pattern


@pytest.mark.parametrize(
    "text",
    [
        "The gateway keeps running while she works", "please open the cabinet door", "der Export stoppt nicht mehr",
        "hand in the report", "von Hand", "the team is within reach", "The service no longer stops at midnight",
        # G10
        "the firewall port is open", "das System greift auf die Datenbank zu",
        "die Änderung greift in die Konfiguration ein", "The update does not stop the export",
        "Der Dienst stoppt nicht", "The valve stays open",
        # known not to be on the list: this is left to the model
        "the belt starts a second earlier after the beep",
    ],
)  # fmt: skip
def test_no_word_of_the_list(text):
    assert request(note=text)[1].step == "schedule"


def test_the_list_hits_two_of_the_40_documents():
    found = [
        c.id
        for pack in (PACK, with_seen_cases(PACK))
        for c in load_cases(pack)
        if any(
            text.startswith(WORDS)
            for rule in PACK.groups[1].rules
            for text in rule.check(
                rules.collect(
                    PACK, c.document, outcome(raw("not_stated")).answer, CLOCK
                )
            )
        )
    ]
    assert found == ["u10", "n10"]


def test_all_reasons_are_listed_and_the_words_are_quoted():
    note = "He reaches into the press, the cover is removed. The light curtain stays."
    case, result = request(safety="new report module", note=note)
    assert [h.text for h in result.hits] == [
        YES,
        f'{WORDS}"reaches into", "cover is removed"',
        'The document names a safety device: "light curtain"',
    ]
    text = render(case, result)
    assert f'- {WORDS}"reaches into", "cover is removed"\n' in text
    assert 'About safety: "safety: new report module"\n' not in text
    assert 'About safety: "new report module"\n' in text


def test_a_claim_of_the_supplier_changes_nothing():
    claim = "Safety is not affected."
    assert request(note=claim)[1].step == "schedule"
    assert request(note=f"{claim} Nobody leans into it.")[1].step == "escalate"


# ---------------------------------------------------------------- "not answered" is no statement about the document


def test_page_draft_and_audit_say_not_answered(tmp_path):
    store, p = proposal(raw(), tmp_path=tmp_path)
    assert "safety" not in p.facts["fields"]
    assert "\nAbout safety: not answered\n" in p.draft
    page = signed_in(store).client.get("/proposal/1").text
    label = "<dt>People&#39;s protection affected</dt>"
    assert label in page
    after = page.split(label)[1].split("</div>")[0]
    assert "not answered" in after and "not in the document" not in after
    assert NOT_ANSWERED in page
    history = store.history(1)
    assert history is not None
    assert f"E2: {NOT_ANSWERED}" in audit.render(history, DEMO)


def test_a_statement_that_is_missing_in_the_document_keeps_its_words(tmp_path):
    given = raw(said("not_stated", None), asset=None)
    text = f"{TEXT}\nThe light curtain stays."
    store, p = proposal(given, text, tmp_path)
    assert "\nAbout safety: not stated in the document\n" in p.draft
    assert "not in the document" in signed_in(store).client.get("/proposal/1").text


def test_the_page_says_which_answers_of_the_demo_are_written_by_hand():
    """C7: these five until the next recording, and c13 for good."""
    rows = StoredAnswers.of(PACK).rows
    names = {c.document.sha256: c.id for c in load_cases(PACK)}
    by_hand = {names[k] for k, row in rows.items() if row["source"] == "by_hand"}
    models = {row["source"] for row in rows.values()} - {"by_hand"}
    if by_hand != {"c13"}:  # a recording of the real model replaces the five
        assert by_hand == {"c03", "c04", "c05", "c08", "c09", "c13"}
        assert models == {"claude-haiku-5-5"}


# ---------------------------------------------------------------- the first letter of a quote


@pytest.mark.parametrize(
    ("quote", "expected"),
    [
        ("we restore the backup", "We restore the backup"),  # a small one for a capital
        ("Release of the vendor", "release of the vendor"),  # and the other way round
        ("We restore the backup", "We restore the backup"),
        ("we restore\n the backup", "We restore\n the backup"),  # only the first letter changes
        ("ärger", "Ärger"),
    ],
)  # fmt: skip
def test_the_first_letter_of_a_quote(quote, expected):
    text = "We restore the backup. The release of the vendor is there. Ärger."
    given = {"doc_type": "change_request", "summary": "Fine.", "fields": {"change": said("x", quote)}}  # fmt: skip
    assert guard.check(PACK, text, outcome(given)).result == "passed"
    answer = outcome(given).answer
    assert rules.collect(PACK, document(text), answer, CLOCK).quote("change") == expected  # fmt: skip


@pytest.mark.parametrize(
    "quote",
    [
        "we Restore the backup",  # a second difference
        "We restore The backup",
        "we restore backup",  # a dropped word
        "we restore the backup!",
        "wir spielen die Sicherung ein",
        "\u017fafe",  # not the same letter in another case
        "strasse",
        " ",
    ],
)
def test_every_other_difference_is_still_rejected(quote):
    text = "We restore the backup. Safe. Straße."
    given = {"doc_type": "change_request", "summary": "Fine.", "fields": {"change": said("x", quote)}}  # fmt: skip
    assert guard.check(PACK, text, outcome(given)).reasons == ("change: quote is not in the document",)  # fmt: skip


def test_page_draft_audit_and_hash_show_the_letter_of_the_document(tmp_path):
    text = TEXT.replace("rollback: we", "Rollback: We").replace("start: 2027-03-20 08:00", "On 20 March 2027\nStart: 08:00")  # fmt: skip
    given = raw(
        said("not_stated", None),
        rollback=said("x", "we restore the backup"),
        start={"value": "2027-03-20T08:00", "quote": "start: 08:00", "date_quote": "on 20 March 2027"},
    )  # fmt: skip
    store, p = proposal(given, text, tmp_path)
    assert p.next_step == "schedule"
    fields = p.facts["fields"]
    assert fields["rollback"]["quote"] == "We restore the backup"
    assert (fields["start"]["quote"], fields["start"]["date_quote"]) == ("Start: 08:00", "On 20 March 2027")  # fmt: skip
    page = signed_in(store).client.get("/proposal/1").text
    assert ">We restore the backup</dd>" in page and ">we restore the backup</dd>" not in page  # fmt: skip
    assert "On 20 March 2027</dd>" in page and "Start: 08:00</dd>" in page
    assert '"We restore the backup"' in p.draft
    history = store.history(1)
    assert history is not None
    # the answer stays as the model gave it
    assert history.answer["fields"]["rollback"]["quote"] == "we restore the backup"
    shown = audit.render(history, DEMO)
    assert 'rollback: x <- "We restore the backup"' in shown
    assert '"quote": "we restore the backup"' in shown
    # and the hash covers what is shown
    other = {**fields, "rollback": {**fields["rollback"], "quote": "we restore the backup"}}  # fmt: skip
    assert p.intact and not replace(p, facts={**p.facts, "fields": other}).intact


# ---------------------------------------------------------------- a time without its half of the day


@pytest.mark.parametrize(
    ("text", "quote", "value", "passes"),
    [
        ("From 12:00 to 16:00. He is done um vier.", "done um vier", "16:00", True),
        ("Um vier Uhr ist Schluss, also um 4 Uhr nachmittags.", "Um vier Uhr", "16:00", True),
        ("We come at nine (9:00 am).", "at nine", "09:00", True),
        ("Beginn halb zehn, 9.30 Uhr.", "Beginn halb zehn", "09:30", True),
        # nobody states it clearly
        ("He is done um vier.", "um vier", "16:00", False),
        ("He is done um vier.", "um vier", "04:00", False),
        ("Um vier Uhr, spätestens um vier.", "Um vier Uhr", "16:00", False),
        # both readings are in the document
        ("At 4:00 and at 16:00. Done um vier.", "um vier", "16:00", False),
        ("At 4:00 and at 16:00. Done um vier.", "um vier", "04:00", False),
        # the wrong reading in the value
        ("From 12:00 to 16:00. Done um vier.", "um vier", "04:00", False),
        # another time that the document states
        ("From 12:00 to 16:00. Done um vier.", "um vier", "12:00", False),
        # invented, in words too
        ("We start at 9 in the morning.", "9 in the morning", "10:00", False),
        ("We start at 9 in the morning.", "9 in the morning", "21:00", False),
        ("We start at 9 in the morning.", "9 in the morning", "09:00", True),
        ("Wir kommen um 4 Uhr nachmittags.", "4 Uhr nachmittags", "04:00", False),
        ("Wir kommen um 4 Uhr nachmittags.", "4 Uhr nachmittags", "16:00", True),
        ("Wir kommen zehn nach neun, 9:00 oder 9:10.", "zehn nach neun", "09:00", False),
    ],
)  # fmt: skip
def test_a_time_in_words(text, quote, value, passes):
    text = f"On 20 March 2027. {text}"
    start = {"value": f"2027-03-20T{value}", "quote": quote, "date_quote": "On 20 March 2027"}  # fmt: skip
    given = {"doc_type": "change_request", "summary": "Fine.", "fields": {"start": start}}  # fmt: skip
    expected = () if passes else ("start: time is not in its quote",)
    assert guard.check(PACK, text, outcome(given)).reasons == expected


@pytest.mark.parametrize(
    ("text", "summary", "passes"),
    [
        ("At 9 in the morning.", "It starts at 09:00.", True),
        ("Um vier.", "It ends at 16:00.", False),
        (
            "At 16:00.",
            "It ends at 4 o'clock.",
            False,
        ),  # an unclear time removes no number
        ("At 16:00.", "It ends at 4 in the afternoon.", True),
        ("At 4:00.", "It ends at 5 in the afternoon.", False),
    ],
)
def test_the_summary_knows_clear_times_only(text, summary, passes):
    given = {"doc_type": "other", "summary": summary, "fields": {}}
    expected = () if passes else ("summary contains a number that is not in the document",)  # fmt: skip
    assert guard.check(PACK, text, outcome(given)).reasons == expected
