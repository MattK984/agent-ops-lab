"""Prompt and answer format come from the pack, and share no passage with a test document."""

import json
import re
from dataclasses import replace

from support import ALL_DOCUMENTS, PACK, SEEN_DOCUMENTS, UNSEEN_DOCUMENTS, VISIT

from intake.pack import DATETIME
from intake.prompt import answer_tool, prompt_version, system_prompt

WORDS = 5


def schema_keys(pack):
    return set(answer_tool(pack)["input_schema"]["properties"]["fields"]["properties"])


def described(pack):
    """Everything the pack says about its types, fields and steps."""
    out = [f"{t.name}. {t.description}" for t in pack.document_types]
    for t in pack.document_types:
        out += [f"{f.label}. {f.description} {f.note}" for f in t.fields]
    return [*out, *(f"{s.label}. {s.meaning}" for s in pack.steps)]


def passages(text):
    """Every run of five words, without punctuation and in lower case."""
    words = re.findall(r"\w+", text.casefold())
    return {tuple(words[i : i + WORDS]) for i in range(len(words) - WORDS + 1)}


def test_the_prompt_of_the_second_pack_has_its_fields_and_none_of_the_first():
    text = system_prompt(VISIT) + json.dumps(answer_tool(VISIT))
    assert schema_keys(VISIT) == {"guest", "arrival", "departure", "escort"}
    for part in (
        "- registration: Somebody registers for a visit.",
        "  - guest (name): Who comes.",
        "  - departure (datetime): Until. It lies after arrival.",
        "  - escort (choice): Whether an escort is asked for. One of: wanted, unknown. For unknown the quote is null.",
        "- unrelated: Anything else.\n  (no fields)",
    ):
        assert part in text
    first = {f.name for t in PACK.document_types for f in t.fields}
    assert schema_keys(VISIT) & first == set()
    # C12: its name, steps, assets and descriptions
    words = {PACK.name, "change request", *(s.name for s in PACK.steps)}
    words |= set(re.findall(r"id: (\S+)", (PACK.folder / "reference.yaml").read_text()))
    for word in words:
        assert not re.search(rf"\b{re.escape(word)}\b", text, re.IGNORECASE), word
    for t in PACK.document_types:
        for description in [t.description, *(f.description for f in t.fields)]:
            assert description not in text


def test_the_schema_of_the_example():
    schema = answer_tool(PACK)["input_schema"]
    assert schema["properties"]["doc_type"]["enum"] == ["change_request", "other"]
    fields = schema["properties"]["fields"]
    assert fields["required"] == [
        "company", "person", "asset", "change", "start", "end", "rollback", "vendor_release", "safety",
    ]  # fmt: skip
    safety = fields["properties"]["safety"]
    assert safety["properties"]["value"]["enum"] == ["yes", "unclear", "not_stated"]
    # it always needs an answer, so there is no null in place of the object; every other field has one
    assert safety["type"] == "object" and "anyOf" not in safety
    for name in fields["required"][:-1]:
        assert fields["properties"][name]["anyOf"][1] == {"type": "null"}


def given(pack, name):
    """The object for one field."""
    fields = answer_tool(pack)["input_schema"]["properties"]["fields"]["properties"]
    return fields[name]["anyOf"][0] if "anyOf" in fields[name] else fields[name]


def test_a_time_has_two_passages_and_no_other_field_has():
    for pack in (PACK, VISIT):
        for f in pack.document_types[0].fields:
            names = ["value", "quote"] + ["date_quote"] * (f.kind == DATETIME)
            schema = given(pack, f.name)
            assert (list(schema["properties"]), schema["required"]) == (names, names)
    assert given(PACK, "start")["properties"]["date_quote"]["type"] == "string"


def test_only_a_choice_without_a_quote_allows_null_for_it():
    types = {f.name: given(PACK, f.name)["properties"]["quote"]["type"] for f in PACK.document_types[0].fields}  # fmt: skip
    assert types.pop("safety") == ["string", "null"]
    assert set(types.values()) == {"string"}


def with_fields(count):
    """The second pack with so many names; each can be null, so each is one part with two types."""
    registration, unrelated = VISIT.document_types
    guest = registration.fields[0]
    fields = tuple(replace(guest, name=f"guest{n}") for n in range(count))
    return replace(VISIT, document_types=(replace(registration, fields=fields), unrelated))  # fmt: skip


def test_the_strict_format_up_to_16_parts_with_more_than_one_type():
    assert (parts_with_several_types(PACK), parts_with_several_types(VISIT)) == (9, 5)
    assert answer_tool(PACK)["strict"] is answer_tool(VISIT)["strict"] is True
    assert parts_with_several_types(with_fields(16)) == 16
    assert answer_tool(with_fields(16))["strict"] is True
    assert "strict" not in answer_tool(with_fields(17))


def parts_with_several_types(pack):
    """Counted here on the text, by another way than the program."""
    text = json.dumps(answer_tool(pack)["input_schema"])
    return len(re.findall(r'"anyOf": \[|"type": \[', text))


def test_a_field_that_always_needs_an_answer():
    text = system_prompt(PACK)
    line = next(x for x in text.splitlines() if x.startswith("  - safety (choice): "))
    assert line.startswith("  - safety (choice): Is there a passage about people who are at or in the equipment (somebody ")  # fmt: skip
    assert line.endswith(
        " that the text does not mention. One of: yes, unclear, not_stated. For not_stated the quote is null. Never null: "
        "answer it for every document, also of another type, then with not_stated."
    )
    assert text.count("Never null: answer it") == 1
    assert '- Fill in the fields of your doc_type only. Every other field is null, except one marked "Never null".\n' in text  # fmt: skip


def test_a_pack_without_such_a_field_keeps_its_prompt():
    text = system_prompt(VISIT)
    assert "Never null" not in text
    assert "- Fill in the fields of your doc_type only. Every other field is null.\n" in text  # fmt: skip


def test_the_text_for_the_model_comes_from_the_field():
    """No word of the example is in the engine."""
    registration, unrelated = VISIT.document_types
    escort = replace(registration.fields[-1], always=True)
    fields = (*registration.fields[:-1], escort)
    pack = replace(VISIT, document_types=(replace(registration, fields=fields), unrelated))  # fmt: skip
    assert "also of another type, then with unknown." in system_prompt(pack)
    assert parts_with_several_types(pack) == 4


def test_the_prompt_names_the_second_passage_only_with_a_time():
    text = system_prompt(PACK)
    assert "value and quote, for a datetime also date_quote" in text
    assert "Never add a time such as 00:00, and never calculate an end" in text
    text = system_prompt(with_fields(2)) + json.dumps(answer_tool(with_fields(2)))
    assert "date_quote" not in text and "datetime" not in text
    assert "an object with value and quote, never a value alone" in text


def test_a_kind_that_the_pack_does_not_use_has_no_rule():
    registration, unrelated = VISIT.document_types
    names_only = replace(registration, fields=registration.fields[:1])
    text = system_prompt(replace(VISIT, document_types=(names_only, unrelated)))
    assert "- name: exactly as written" in text and "YYYY" not in text


def test_no_text_for_the_model_shares_five_words_with_a_document():
    """C4. Otherwise the eval would measure the prompt."""
    ours = set()
    for text in (
        system_prompt(PACK),
        json.dumps(answer_tool(PACK)),
        (PACK.folder / "pack.py").read_text("utf-8"),
        *described(PACK),
    ):
        ours |= passages(text)
    documents = sorted(
        [
            *ALL_DOCUMENTS.iterdir(),
            *SEEN_DOCUMENTS.iterdir(),
            *UNSEEN_DOCUMENTS.iterdir(),
        ]
    )
    assert len(documents) == 16 + 24 + 12
    for path in documents:
        assert passages(path.read_text("utf-8")) & ours == set(), path.name


def test_that_search_would_find_a_passage():
    c07 = (ALL_DOCUMENTS / "c07.txt").read_text("utf-8")
    assert passages("One of our\ntechnicians, will") & passages(c07)
    assert not passages("One of our technicians") & passages(c07)


def test_the_version_changes_with_the_pack():
    assert re.fullmatch(r"intake-v1-[0-9a-f]{8}", prompt_version(PACK))
    assert prompt_version(PACK) == prompt_version(PACK) != prompt_version(VISIT)
    first, *others = PACK.document_types
    changed = replace(PACK, document_types=(replace(first, description="x"), *others))
    assert prompt_version(changed) != prompt_version(PACK)


def test_the_version_changes_with_the_strict_format(monkeypatch):
    before = prompt_version(PACK)
    monkeypatch.setattr("intake.prompt.MAX_SEVERAL_TYPES", 8)
    assert "strict" not in answer_tool(PACK) and prompt_version(PACK) != before
