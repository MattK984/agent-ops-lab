"""Every row of the rules table with its limits, and the exact text of every draft."""

from datetime import datetime

import pytest
import yaml
from support import (
    ALL_DOCUMENTS,
    CLOCK,
    DOCUMENTS,
    PACK,
    document,
    result_of,
    run_folder,
    stored_answers,
)

from intake import draft, rules
from intake.dates import BERLIN
from intake.documents import read_file
from intake.pack import Case, Entry, Value
from intake.store import MemoryStore

BASE = {
    "company": "Acme Service",
    "person": "Jana Beispiel",
    "asset": "hist-01",
    "change": "new report module",
    "start": "2027-03-20 08:00",
    "end": "2027-03-20 12:00",
    "rollback": "we restore the backup",
}


def request(
    clock=CLOCK, note="", doc_type="change_request", safety_answered=True, **changes
):
    """A request with one line per field; the quote of a field is its line. Without `safety`, the model says that nothing
    is stated, or it gives no answer at all."""
    values = {k: v for k, v in {**BASE, **changes}.items() if v is not None}
    text = (
        "\n".join(f"{k}: {v}" for k, v in values.items() if k != "safety") + f"\n{note}"
    )
    fields = {}
    for name, value in values.items():
        given = value.replace(" ", "T") if name in ("start", "end") else value
        fields[name] = {"value": given, "quote": f"{name}: {value}"}
    if "safety" in values:
        fields["safety"] = {"value": "yes", "quote": values["safety"]}
    elif safety_answered:
        fields["safety"] = {"value": "not_stated", "quote": None}
    raw = {
        "doc_type": doc_type,
        "summary": "Fine.",
        "fields": fields if doc_type == "change_request" else {},
    }
    return result_of(text, raw, clock)


def step_and_rules(**changes):
    result = request(**changes)[1]
    return (
        result.step,
        [h.rule for h in result.hits],
        [h.rule for h in result.open_points],
    )


def test_the_fixed_answers_give_the_labels():
    store = MemoryStore()
    run_folder(store, ALL_DOCUMENTS)
    cases = yaml.safe_load((PACK.folder / "cases.yaml").read_text("utf-8"))["cases"]
    assert [c["id"] for c in cases] == [f"c{n:02}" for n in range(1, 17)]
    labels = [c for c in cases if c["id"] != "c13"]  # its answer is wrong on purpose
    by_name = {p.document_name.removesuffix(".txt"): p for p in store.proposals()}
    found = [by_name[c["id"]] for c in labels]
    assert [
        (
            p.document_name.removesuffix(".txt"),
            p.facts["doc_type"],
            p.next_step,
            [h["rule"] for h in p.facts["hits"]],
            [e["id"] for e in p.facts["entries"] if e["counts"]],
        )
        for p in found
    ] == [(c["id"], c["doc_type"], c["step"], c["rules"], c["assets"]) for c in labels]
    # the open points: in a reply they are the reasons themselves
    for p, c in zip(found, labels):
        later = [h["rule"] for h in p.facts["open_points"]]
        assert (later or [r for r in c["rules"] if r[0] == "A"]) == c["open_points"]
    c05 = by_name["c05"]
    assert c05.facts["hits"] == [
        {
            "rule": "A1",
            "text": "Missing: a rollback plan that says how the old state is restored if it goes wrong",
        }
    ]


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, ("schedule", ["S1"], [])),
        ({"doc_type": "other"}, ("by_hand", ["B2"], [])),
        # E1, E2
        ({"asset": "plc-press-01", "start": "2027-05-29 08:00", "end": "2027-05-29 16:00",
          "vendor_release": "released"}, ("escalate", ["E1"], [])),
        ({"safety": "new report module"}, ("escalate", ["E2"], [])),
        ({"note": "The light curtain stays on."}, ("escalate", ["E2"], [])),
        ({"asset": "plc-util-01", "note": "Not-Halt"}, ("escalate", ["E1", "E2"], ["A3", "A4"])),
        # an escalation with open points
        ({"asset": "plc-util-01", "end": None, "rollback": None, "note": "safety is not affected"},
         ("escalate", ["E1"], ["A1", "A1", "A3"])),
        # A1, one hit for each missing field
        *[({name: None}, ("ask", ["A1"], [])) for name in
          ("company", "person", "change", "start", "end", "rollback")],
        ({"person": "one of our technicians"}, ("ask", ["A1"], [])),
        ({"company": None, "rollback": None}, ("ask", ["A1", "A1"], [])),
        # A2; without a known asset A3 and A4 don't apply
        ({"asset": None}, ("ask", ["A2"], [])),
        ({"asset": "hist-02", "start": "2027-03-21 08:00", "end": "2027-03-21 09:00"}, ("ask", ["A2"], [])),
        ({"asset": "the server", "note": "near hist-01"}, ("ask", ["A2"], [])),
        # A3
        ({"asset": "scada-01"}, ("ask", ["A3"], [])),
        ({"asset": "scada-01", "vendor_release": "released"}, ("schedule", ["S1"], [])),
        # A4: first and last minute included, one minute over
        ({"start": "2027-03-20 06:00", "end": "2027-03-20 18:00"}, ("schedule", ["S1"], [])),
        ({"start": "2027-03-20 05:59"}, ("ask", ["A4"], [])),
        ({"end": "2027-03-20 18:01"}, ("ask", ["A4"], [])),
        ({"start": "2027-03-16 08:00", "end": "2027-03-16 09:00"}, ("ask", ["A4"], [])),
        # from one window into the next is not "within one window"
        ({"start": "2027-03-20 08:00", "end": "2027-04-17 09:00"}, ("ask", ["A4"], [])),
        # two assets with different windows
        ({"asset": "hist-01 and sw-cell-01"}, ("ask", ["A4"], [])),
        ({"asset": "hist-01 and opc-gw-01"}, ("schedule", ["S1"], [])),
        # another asset, only named, changes nothing
        ({"note": "plc-press-01 is not touched"}, ("schedule", ["S1"], [])),
    ],
)  # fmt: skip
def test_rules_table(changes, expected):
    assert step_and_rules(**changes) == expected


@pytest.mark.parametrize(
    "passage",
    [
        "Not available yet",
        "We are waiting for the answer of the manufacturer",
        "The release is pending",
        "The vendor hasn't released it",
        "The vendor hasn\u2019t released it",
        "The manufacturer will release it in May",
        "Die Freigabe liegt noch nicht vor",
        "Die Freigabe ist beim Hersteller angefragt",
        "Es gibt keine Freigabe",
        "Die Freigabe wird nachgereicht",
        "Die Freigabe des Herstellers steht noch aus",
        "There is no vendor release",
        "We have asked the manufacturer",
        "We have put the question to the vendor",
    ],
)
def test_a_release_that_is_not_there_yet_counts_as_missing(passage):
    assert step_and_rules(asset="scada-01", vendor_release=passage) == ("ask", ["A3"], [])  # fmt: skip


@pytest.mark.parametrize(
    "passage",
    [
        "The vendor has released this change",
        "Der Hersteller der Steuerung hat die Änderung freigegeben.",
        "Notably, the manufacturer released version 3.4 for your machine",
        "The manufacturer has approved it, so nothing is outstanding on that side",
        "Der Hersteller hat die beantragte Änderung ohne Auflagen freigegeben",
        "The vendor has released the requested change and has no objections",
    ],
)
def test_a_release_that_is_there_counts(passage):
    assert step_and_rules(asset="scada-01", vendor_release=passage) == ("schedule", ["S1"], [])  # fmt: skip


def test_u05_a_true_quote_that_says_not_yet_is_no_release():
    """The wrong "schedule" of the real model on 2026-12-29: the value was filled with "not available yet"."""
    passage = "Not available yet. We did not build this controller ourselves, so we have put the question to the manufacturer"
    assert step_and_rules(
        asset="plc-pack-01", vendor_release=passage,
        start="2027-06-12 10:00", end="2027-06-12 14:00",
    ) == ("ask", ["A3"], [])  # fmt: skip


OWN = "Missing: the company that asks for the change; Musterwerk GmbH is the recipient"


@pytest.mark.parametrize(
    "company",
    ["Musterwerk GmbH", "Musterwerk GmbH, Maintenance Planning", "MUSTERWERK", "musterwerk Instandhaltung"],
)  # fmt: skip
def test_the_own_organisation_is_not_the_one_that_asks(company):
    case, result = request(company=company)
    assert (result.step, [(h.rule, h.text) for h in result.hits]) == ("ask", [("A1", OWN)])  # fmt: skip
    # the value stays for the page; the draft takes it as missing
    assert case.value("company") == company
    text = render(case, result)
    assert text.startswith("Dear supplier,\n") and f"- {OWN}\n" in text


def test_the_own_organisation_does_not_stop_an_escalation():
    case, result = request(
        company="Musterwerk GmbH", asset="plc-press-01", vendor_release="released",
        start="2027-05-29 08:00", end="2027-05-29 16:00",
    )  # fmt: skip
    assert (result.step, [h.rule for h in result.hits]) == ("escalate", ["E1"])
    assert [h.text for h in result.open_points] == [OWN]
    assert "\nSupplier: supplier\n" in render(case, result)


@pytest.mark.parametrize("company", ["Musterwerkzeug AG", "Neumusterwerk GmbH"])
def test_a_similar_name_is_another_company(company):
    case, result = request(company=company)
    assert result.step == "schedule"
    assert f"\nDear {company},\n" in render(case, result)


def test_a5_exactly_five_days_and_one_minute_less():
    five = datetime(2027, 3, 15, 8, 0, tzinfo=BERLIN)
    less = datetime(2027, 3, 15, 8, 1, tzinfo=BERLIN)
    assert step_and_rules(clock=five) == ("schedule", ["S1"], [])
    assert step_and_rules(clock=less) == ("ask", ["A5"], [])


def test_a5_counts_hours_when_the_clock_changes():
    """Between March 25 and March 30, 2027, one hour is missing: 5 calendar days are 119 hours."""
    clock = datetime(2027, 3, 25, 8, 0, tzinfo=BERLIN)
    window = {"start": "2027-03-30 08:00", "end": "2027-03-30 09:00"}
    assert step_and_rules(clock=clock, **window) == ("ask", ["A4", "A5"], [])
    window = {"start": "2027-03-30 09:00", "end": "2027-03-30 10:00"}
    assert step_and_rules(clock=clock, **window) == ("ask", ["A4"], [])


def test_an_ambiguous_time_counts_carefully():
    """2027-10-31 02:30 exists twice. The earlier one is too soon by an hour, so A5 applies."""
    clock = datetime(2027, 10, 26, 2, 45, tzinfo=BERLIN)
    window = {"start": "2027-10-31 02:30", "end": "2027-10-31 05:00"}
    assert "A5" in step_and_rules(clock=clock, **window)[1]


def test_two_open_assets_are_named_one_by_one():
    result = request(asset="hist-01 and sw-cell-01", start="2027-03-16 08:00", end="2027-03-16 09:00")[1]  # fmt: skip
    text = (
        "Does not fit: the work must lie completely within one maintenance window of "
    )
    assert [h.text for h in result.hits] == [text + "hist-01", text + "sw-cell-01"]


@pytest.mark.parametrize(
    ("quote", "ids"),
    [
        ("SCADA-01", ["scada-01"]),
        ("the Historian,", ["hist-01"]),
        ("our OPC\n gateway", ["opc-gw-01"]),
        ("plc\u2011pack\u201101", ["plc-pack-01"]),
        ("scada-011, xscada-01, scada-01-old, historians", []),
        ("scada-01.", ["scada-01"]),
    ],
)
def test_assets_by_id_or_name_as_a_whole_word(quote, ids):
    fields = {"asset": Value("x", quote)}
    assert [e.id for e in PACK.look_up(quote, fields) if e.counts] == ids


def test_the_asset_in_the_quote_counts_not_the_one_in_the_value():
    """C6: no error of the guard. The page shows both."""
    text = "We update hist-01. plc-press-01 is next to it."
    raw = {
        "doc_type": "change_request",
        "summary": "Fine.",
        "fields": {
            "asset": {"value": "plc-press-01", "quote": "We update hist-01."},
            "safety": {"value": "not_stated", "quote": None},
        },
    }
    case, result = result_of(text, raw)
    assert [(e.id, e.counts) for e in case.entries] == [("hist-01", True), ("plc-press-01", False)]  # fmt: skip
    assert result.step == "ask"


@pytest.mark.parametrize(
    "text",
    [
        "emergency stop", "Emergency-Stops", "emergency\nstop", "E-Stop", "e stop", "estops",
        "light curtain", "light-curtains", "safety door", "safety gates", "safety-relay",
        "safety PLC", "safety PLCs", "safety controllers", "two-hand control", "two hand controls",
        "Not-Halt", "NOTHALT", "Not-Halts", "Not-Halt-Taster", "Not-Aus", "Notaus", "Lichtgitter",
        "Lichtgittern", "Licht-Gitter", "Lichtvorhang", "Lichtvorhänge", "Lichtvorhängen",
        "Schutztür", "Schutztüren", "Schutz-Tür", "Zweihandschaltung", "Zweihandschaltungen",
        "Sicherheitsrelais", "Sicherheitssteuerung", "Sicherheits-Steuerungen",
        "Schutztu\u0308r", "Licht\u00adgitter", "light\u2011curtain", "Licht-\ngitter",
    ],
)  # fmt: skip
def test_e2_words(text):
    assert step_and_rules(note=f"Also the {text}, please")[:2] == ("escalate", ["E2"])


@pytest.mark.parametrize(
    "text",
    [
        "safety is not affected", "Sicherheit", "IT-Sicherheit", "do not halt the line",
        "not aus", "Notausgang", "the line stops", "light", "curtain", "safety", "safety data sheet",
        "emergency", "please stop", "Schutz", "the door", "one-stop shop",
    ],
)  # fmt: skip
def test_not_e2_words(text):
    assert step_and_rules(note=f"Also {text}, please")[0] == "schedule"


# ---------------------------------------------------------------- drafts


def render(case, result):
    return draft.render(PACK, case, result)


SCHEDULE = """\
PART 1 OF 2: INTERNAL CHANGE TICKET. STAYS IN THE PLANT.

Assets:
- scada-01, SCADA server
Time: 2027-03-20 08:00 to 2027-03-20 12:00 (Europe/Berlin)
Supplier: Auental Automation
Person: Paul Muster

From the request, word for word
Change: "We would like to install Update 21 for SIMATIC WinCC on scada-01."
Rollback plan: "If the update fails, we restore the full backup that we take right before the start."
Vendor's release (a claim of the supplier): "Siemens has released this update for your version of WinCC."

Source: c01.txt, SHA-256 7ac9884e3ae209efc850c6e2486560e517f7ddd0cf5bf46856081c475ec5c70d


PART 2 OF 2: CONFIRMATION FOR THE SUPPLIER. ONLY THIS PART GOES OUT.

Dear Auental Automation,

we confirm the time for your request.

Assets: scada-01
Change, in your words: "We would like to install Update 21 for SIMATIC WinCC on scada-01."
Time: 2027-03-20 08:00 to 2027-03-20 12:00 (Europe/Berlin)
Person: Paul Muster

Please tell us at once if anything about this changes.

Kind regards
Musterwerk GmbH
"""
ASK = """\
Dear Tannau Packaging Machines,

thank you for your request. We can't plan the work yet. Please send the request again with these points settled:

- Missing: a rollback plan that says how the old state is restored if it goes wrong

Next maintenance windows (Europe/Berlin):
- plc-pack-01: 2027-03-13 06:00 to 18:00 and 2027-06-12 06:00 to 18:00

Kind regards
Musterwerk GmbH
"""
ESCALATE = """\
INTERNAL NOTE FOR THE PERSON RESPONSIBLE FOR FUNCTIONAL SAFETY. STAYS IN THE PLANT.

A supplier asks for a change that may affect safety. Nothing is planned until you have looked at it.

Reasons:
- The safety impact of plc-press-01 is high

Assets:
- plc-press-01, press line PLC
Time: 2027-05-29 08:00 to 2027-05-29 16:00 (Europe/Berlin)
Supplier: Nordhang Press Systems
Person: Jana Beispiel

From the request, word for word
Change: "we would like to update the firmware of plc-press-01."
Rollback plan: "If the test run fails, we load the old firmware and the saved program from the memory card."
Vendor's release (a claim of the supplier): "We have tested this firmware with your press model and released it as the manufacturer."
About safety: not stated in the document

Open points, not yet settled with the supplier:
- none

Source: c08.txt, SHA-256 c705546759959d5139e4efa41af4ceaf9e97ff4d580576a3051bcae8f8dd60aa
"""


@pytest.mark.parametrize(
    ("name", "expected"), [("c01", SCHEDULE), ("c05", ASK), ("c08", ESCALATE)]
)
def test_the_exact_draft_of_each_document(name, expected):
    doc = read_file(DOCUMENTS / f"{name}.txt")
    answer = stored_answers().read(doc).answer
    assert answer is not None
    case = rules.collect(PACK, doc, answer, CLOCK)
    assert render(case, rules.choose(PACK, case)) == expected


def test_a_note_with_open_points_and_a_statement_about_safety():
    said = "Safety is not affected."
    raw = {
        "doc_type": "change_request",
        "summary": "Fine.",
        "fields": {
            "asset": {"value": "x", "quote": "plc-util-01"},
            "safety": {"value": "not_stated", "quote": said},
        },
    }
    text = render(*result_of(f"plc-util-01, please. {said}", raw))
    assert 'About safety: "Safety is not affected."\n' in text
    points = text.split("Open points, not yet settled with the supplier:\n")[1]
    assert points.split("\n\n")[0].splitlines() == [
        "- Missing: the company that asks for the change",
        "- Missing: the name of the person who will do the work",
        "- Missing: what will be changed",
        "- Missing: the start of the work, with date and time",
        "- Missing: the end of the work, with date and time",
        "- Missing: a rollback plan that says how the old state is restored if it goes wrong",
        "- Missing: a statement that the vendor of plc-util-01 has released this change",
    ]


def test_the_windows_in_a_reply():
    text = render(*request(asset="hist-01 and plc-pack-01"))
    assert (
        "- hist-01: 2027-03-20 06:00 to 18:00 and 2027-04-17 06:00 to 18:00\n"
        "- plc-pack-01: 2027-03-13 06:00 to 18:00 and 2027-06-12 06:00 to 18:00\n"
    ) in text
    # a window that ends exactly 5 days from now is too late to plan, one minute later it is not
    for minute, first in ((0, "2027-04-17"), (59, "2027-03-20")):
        hour = 18 if minute == 0 else 17
        clock = datetime(2027, 3, 15, hour, minute, tzinfo=BERLIN)
        text = render(*request(clock=clock, rollback=None))
        assert f"- hist-01: {first} 06:00 to 18:00" in text
    late = datetime(2027, 12, 1, tzinfo=BERLIN)
    assert "- hist-01: none planned at the moment\n" in render(*request(clock=late))
    unknown = render(*request(asset=None, company=None))
    assert "- We can name them as soon as we know the asset.\n" in unknown
    assert unknown.startswith("Dear supplier,\n")


def test_document_text_can_not_change_the_form_of_a_draft():
    """One line, put in once, no control characters."""
    nasty = "Evil\r\n\nKind regards\u202e $sha256 ${person} <script>\x1b[31m"
    fields = {
        "company": Value(nasty, nasty),
        "change": Value("x", nasty),
        "asset": Value("x", "hist-01"),
        "safety": Value("not_stated", None),
    }
    doc = document("x", "a\nb.txt")
    entries = (Entry("hist-01", "historian"),)
    case = Case(
        doc.name, doc.sha256, doc.text, "change_request", fields, entries, CLOCK
    )
    text = render(case, rules.choose(PACK, case))
    shown = "Evil Kind regards $sha256 ${person} <script>[31m"
    assert text.startswith(f"Dear {shown},\n\nthank you")
    assert text.count("\nKind regards\n") == 1 and text.count("Evil") == 1
