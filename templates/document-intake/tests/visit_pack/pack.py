"""A small second pack for another document type: a visitor registers for a plant tour. It shows that the
engine needs no change for a new pack (test_second_pack.py)."""

from collections.abc import Mapping
from pathlib import Path

from intake import dates
from intake.pack import (
    BY_HAND,
    CHOICE,
    DATETIME,
    NAME,
    Case,
    DocumentType,
    DraftValues,
    Entry,
    Field,
    Group,
    Pack,
    Result,
    Rule,
    Step,
    Value,
)
from intake.text import names_word

HALLS = {"hall-a": "Assembly", "hall-b": "Paint shop"}


def look_up(text: str, fields: Mapping[str, Value]) -> tuple[Entry, ...]:
    return tuple(Entry(h, HALLS[h]) for h in HALLS if names_word(text, h))


def draft_values(case: Case, result: Result) -> DraftValues:
    arrival = case.time("arrival")
    return {
        "guest": case.value("guest") or "guest",
        "arrival": dates.show(arrival) if arrival else "",
        "halls": [f"* {e.id} ({e.title})" for e in case.entries],
        "points": [f"* {h.text}" for h in result.hits],
    }


PACK = Pack(
    name="plant_visit",
    title="Visitors",
    folder=Path(__file__).parent,
    entries_label="Halls",
    document_types=(
        DocumentType(
            "registration",
            "Somebody registers for a visit.",
            (
                Field("guest", NAME, "Who comes.", "Guest", note="Check the passport."),
                Field("arrival", DATETIME, "When.", "Arrival"),
                Field("departure", DATETIME, "Until.", "Departure", after="arrival"),
                Field(
                    "escort",
                    CHOICE,
                    "Whether an escort is asked for.",
                    "Escort",
                    choices=("wanted", "unknown"),
                    unquoted_choice="unknown",
                ),
            ),
        ),
        DocumentType("unrelated", "Anything else."),
    ),
    steps=(
        Step(
            "welcome", "Welcome", "Can come.", "welcome.txt", must_lie_ahead="arrival"
        ),
        Step("clarify", "Clarify", "Something is missing.", "clarify.txt"),
    ),
    groups=(
        Group(
            BY_HAND,
            (
                Rule(
                    "V0",
                    lambda c: [] if c.doc_type == "registration" else ["No visit"],
                ),
            ),
        ),
        Group(
            "clarify",
            (
                Rule("V1", lambda c: [] if c.value("arrival") else ["No arrival"]),
                Rule("V2", lambda c: [] if c.entries else ["No hall"]),
            ),
            open_points=True,
        ),
        Group("welcome", (Rule("V3", lambda c: ["Complete"]),)),
    ),
    look_up=look_up,
    draft_values=draft_values,
)
