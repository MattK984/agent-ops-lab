"""Prompt and answer format come from the pack, and share no passage with a test document."""

import json
import re
from dataclasses import replace

from support import ALL_DOCUMENTS, PACK, UNSEEN_DOCUMENTS, VISIT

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
    safety, nothing = fields["properties"]["safety"]["anyOf"]
    assert safety["properties"]["value"]["enum"] == ["yes", "not_stated"]
    assert nothing == {"type": "null"}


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
    documents = sorted([*ALL_DOCUMENTS.iterdir(), *UNSEEN_DOCUMENTS.iterdir()])
    assert len(documents) == 16 + 12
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
