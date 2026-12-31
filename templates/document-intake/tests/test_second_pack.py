"""Engine and pack stay apart: the engine contains no word of the pack, and a second pack for another document
type runs from intake to release."""

import ast
import re
from dataclasses import replace
from pathlib import Path

import pytest
from support import (
    CLOCK,
    PACK,
    ROOT,
    VISIT,
    FixedReader,
    days,
    folder_with,
    run_folder,
    signed_in,
)

from intake.pack import Field, Pack, Step, load_pack, problems
from intake.store import MemoryStore, proposal_hash

ENGINE = sorted(
    p
    for folder in ("src/intake", "db")
    for p in (ROOT / folder).rglob("*")
    if p.suffix in (".py", ".html", ".css", ".sql", ".sh")
)


def pack_words(pack: Pack) -> set[str]:
    """Never allowed in the engine, not even in a comment."""
    module = (pack.folder / "reference.yaml").read_text("utf-8")
    ids = set(re.findall(r"^  - id: (\S+)", module, re.MULTILINE))
    assert len(ids) == 7
    return {pack.name, pack.name.replace("_", " ")} | ids | {s.name for s in pack.steps}


def field_names(pack: Pack) -> set[str]:
    return {f.name for t in pack.document_types for f in t.fields}


def found_words(text: str, words: set[str]) -> set[str]:
    return {
        w
        for w in words
        if re.search(rf"(?<!\w){re.escape(w)}(?!\w)", text, re.IGNORECASE)
    }


def constants(path: Path, text: str) -> set[str]:
    """Where a field name counts: whole string constants, in templates also keys and attributes."""
    if path.suffix == ".py":
        return {
            n.value
            for n in ast.walk(ast.parse(text))
            if isinstance(n, ast.Constant) and isinstance(n.value, str)
        }
    if path.suffix == ".html":
        code = " ".join(re.findall(r"\{[{%].*?[%}]\}", text, re.DOTALL))
        attributes = re.findall(r"[\s<]([\w-]+)=", text)
        keys = re.findall(r"\.(\w+)|[\[(]['\"](\w+)['\"]", code)
        return {a or b for a, b in keys} | set(attributes)
    if path.suffix == ".sql":
        return set(re.findall(r"'([^']*)'", text))
    return set()


def test_the_engine_has_no_word_of_the_pack():
    assert len(ENGINE) > 20
    for path in ENGINE:
        text = path.read_text("utf-8")
        assert found_words(text, pack_words(PACK)) == set(), path
        assert constants(path, text) & field_names(PACK) == set(), path


def test_the_search_would_find_them():
    assert found_words("-- the ask step", pack_words(PACK)) == {"ask"}
    assert found_words("task, basket", pack_words(PACK)) == set()
    assert "start" in constants(Path("a.py"), "x = facts['start']")
    assert "restart" not in field_names(PACK)
    assert "person" in constants(Path("a.html"), "<p>{{ p.facts.person }}</p>")
    assert "person" in constants(Path("a.html"), "<p>{{ facts['person'] }}</p>")
    assert "end" in constants(Path("a.html"), '<input end="1">')
    assert "safety" in constants(Path("a.sql"), "CHECK (x <> 'safety')")


def test_a_second_pack_from_intake_to_release():
    store = MemoryStore()
    code, lines = run_folder(store, VISIT.folder / "documents", pack=VISIT)
    assert (code, lines) == (0, ["v1.txt: proposal 1, next step welcome"])
    page = signed_in(store, pack=VISIT)
    text = page.client.get("/proposal/1").text
    for part in ("Halls", "hall-a", "Guest: Check the passport.", "Welcome", "V3"):
        assert part in text
    assert page.decide(1, "approve").status_code == 303
    draft = (
        "Dear Ada Sample,\n\nwe expect you on 2027-04-05 14:00:\n* hall-a (Assembly)\n"
    )
    download = page.client.get("/proposal/1/draft")
    assert download.text == draft
    p = store.proposals()[0]
    assert p.hash == proposal_hash(p.document_sha256, p.facts, "welcome", draft)


def test_the_second_pack_gets_the_guard_the_groups_and_the_time_limit(tmp_path):
    store = MemoryStore()
    text = "I am Ada Sample. Arrival: 5 April 2027, 14:00."
    when = {"value": "2027-04-05T14:00", "quote": "Arrival: 5 April 2027, 14:00"}
    good = {
        "doc_type": "registration",
        "summary": "A visit.",
        "fields": {"arrival": when},
    }
    for name, raw in (
        ("a.txt", good),
        ("b.txt", {**good, "fields": {"arrival": when, "departure": when}}),
        ("c.txt", {**good, "doc_type": "unrelated", "fields": {}}),
    ):
        folder = folder_with(tmp_path / name[0], {name: f"{text} {name}"})
        run_folder(store, folder, FixedReader(raw), pack=VISIT)
    assert [(p.next_step, p.facts["hits"]) for p in store.proposals()] == [
        ("clarify", [{"rule": "V2", "text": "No hall"}]),
        (
            "by_hand",
            [
                {
                    "rule": "B1",
                    "text": "The guard rejected the answer: departure is not after arrival",
                }
            ],
        ),
        ("by_hand", [{"rule": "V0", "text": "No visit"}]),
    ]


def test_the_second_pack_reads_a_date_apart_from_its_times(tmp_path):
    """Two times with two passages each, without code of its own."""
    text = "I am Ada Sample and would like to see hall-a.\nI come on the 5th of April 2027.\nI stay from 2 to 4 pm."
    when = {"quote": "from 2 to 4 pm", "date_quote": "on the 5th of April 2027"}
    raw = {
        "doc_type": "registration",
        "summary": "Ada Sample visits hall-a on 2027-04-05 from 14:00 to 16:00.",
        "fields": {
            "arrival": {"value": "2027-04-05T14:00", **when},
            "departure": {"value": "2027-04-05T16:00", **when},
        },
    }
    store = MemoryStore()
    folder = folder_with(tmp_path / "in", {"v.txt": text})
    _, lines = run_folder(store, folder, FixedReader(raw), pack=VISIT)
    assert lines == ["v.txt: proposal 1, next step welcome"]
    page = signed_in(store, pack=VISIT)
    shown = page.client.get("/proposal/1").text
    assert shown.count("on the 5th of April 2027</dd>") == 2
    assert page.decide(1, "approve").status_code == 303
    assert "2027-04-05 14:00" in page.client.get("/proposal/1/draft").text


def test_a_missing_choice_without_the_mark_still_counts_as_the_one_without_a_quote():
    """The second pack has no field that always needs an answer, so nothing changes for it."""
    assert not any(f.always for t in VISIT.document_types for f in t.fields)
    store = MemoryStore()
    run_folder(store, VISIT.folder / "documents", pack=VISIT)
    assert store.proposals()[0].facts["fields"]["escort"] == {
        "value": "unknown",
        "quote": None,
    }


def test_a_start_that_has_passed_can_only_be_rejected():
    """C3: rules can't cause it in the demo, so the proposal is made by hand: its clock is late."""
    store = MemoryStore()
    late = CLOCK + days(60)
    run_folder(store, VISIT.folder / "documents", pack=VISIT, clock=late)
    page = signed_in(store, pack=VISIT)
    answer = page.decide(1, "approve")
    assert answer.status_code == 409
    assert "The planned start has passed" in answer.text and store.releases == {}
    assert page.decide(1, "reject", reason="Too late").status_code == 303


def test_mistakes_in_a_pack_are_named(tmp_path):
    broken = replace(
        VISIT,
        steps=(
            Step("by_hand", "", "", "x.txt"),
            Step("a", "", "", "welcome.txt", "guest"),
        ),
        document_types=(
            replace(
                VISIT.document_types[0],
                fields=(
                    Field("guest", "kind", "", ""),
                    Field("b", "choice", "", "", unquoted_choice="z"),
                    Field("c", "datetime", "", "", after="guest"),
                    Field("d", "name", "", "", always=True),
                    Field("e", "choice", "", "", choices=("x", "y"), always=True),
                    Field("f", "choice", "", "", ("x", "y"), "y", always=True),
                ),
            ),
        ),
    )
    assert problems(broken) == [
        "by_hand belongs to the engine and can't be a step of the pack",
        "field guest: unknown kind kind",
        "field b: choices belong to the kind choice, and only",
        "field b: z is not one of its choices",
        "field d: always is only for a choice with a choice that needs no quote",
        "field e: always is only for a choice with a choice that needs no quote",
        "field c: a period needs two fields of kind datetime",
        "step by_hand: drafts/x.txt is missing",
        "step a: guest is not a time",
        "a group names the unknown step clarify",
        "a group names the unknown step welcome",
    ]
    with pytest.raises(SystemExit, match="there is no pack in"):
        load_pack(tmp_path)
