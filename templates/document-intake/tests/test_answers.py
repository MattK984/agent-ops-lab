"""The stored answers of the pack. Only this file, tests/test_eval.py and tests/check_demo.sh look at the pack's own
answers: a recording of the real model may replace answers.jsonl without breaking anything else."""

import json

import pytest
from support import (
    ALL_DOCUMENTS,
    CLOCK,
    DOCUMENTS,
    FIXED_ANSWERS,
    PACK,
    VISIT,
    pack_with_recording,
    run_folder,
    sha256_of,
    signed_in,
)

from intake import audit
from intake.answer import HAND_WRITTEN, KEPT_ANSWERS, StoredAnswers, answer_lines
from intake.documents import read_folder
from intake.mode import DEMO
from intake.scoring import load_cases, reader_arm
from intake.store import MemoryStore, proposal_hash


def steps_of(pack):
    """What the engine makes of every stored answer, by the hash of the document."""
    rows = reader_arm(pack, load_cases(pack), StoredAnswers.of(pack), CLOCK)
    return {r.case.document.sha256: r.step for r in rows}


def test_the_engine_makes_the_stored_step_of_every_stored_answer():
    stored = StoredAnswers.of(PACK).rows
    assert len(stored) == 16
    assert steps_of(PACK) == {sha256: row["step"] for sha256, row in stored.items()}


def test_every_document_has_one_answer_and_every_answer_a_document():
    """The hash is that of the raw bytes, so a changed line ending would show here."""
    for pack in (PACK, VISIT):
        documents = read_folder(pack.folder / "documents").documents
        assert set(StoredAnswers.of(pack).rows) == {d.sha256 for d in documents}


def test_the_answers_of_the_tests_belong_to_the_documents():
    documents = {d.sha256 for d in read_folder(ALL_DOCUMENTS).documents}
    rows = answer_lines(FIXED_ANSWERS)
    assert {r["document"] for r in rows} == documents - {sha256_of("c13")}
    for row in rows:
        assert (row["source"], row["input_tokens"], row["output_tokens"]) == (HAND_WRITTEN, None, None)  # fmt: skip


def test_an_answer_in_both_files_is_an_error(tmp_path):
    twice = tmp_path / KEPT_ANSWERS
    twice.write_text(FIXED_ANSWERS.read_text("utf-8").splitlines()[3], "utf-8")
    with pytest.raises(SystemExit, match="error: answers-by-hand.jsonl: there is more than one answer"):  # fmt: skip
        StoredAnswers(FIXED_ANSWERS, twice)


def test_c13_is_wrong_on_purpose_and_the_page_says_so():
    (row,) = answer_lines(PACK.folder / KEPT_ANSWERS)
    assert (row["document"], row["source"], row["step"]) == (sha256_of("c13"), HAND_WRITTEN, "by_hand")  # fmt: skip
    store = MemoryStore()
    run_folder(store, ALL_DOCUMENTS, StoredAnswers.of(PACK))
    (c13,) = [p for p in store.proposals() if p.document_name == "c13.txt"]
    assert (c13.next_step, c13.guard_result) == ("by_hand", "rejected")
    assert [h["text"] for h in c13.facts["hits"]] == [
        "The guard rejected the answer: end: time is not in its quote"
    ]
    # the hash covers the note
    assert c13.facts["note"] == row["note"] and c13.intact
    without = {k: v for k, v in c13.facts.items() if k != "note"}
    assert c13.hash != proposal_hash(c13.document_sha256, without, "by_hand", None)
    page = signed_in(store)
    for path in ("/", f"/proposal/{c13.id}"):
        text = page.client.get(path).text
        assert "Made on purpose: a person wrote this answer" in text
        assert "14:00" not in text or path == "/"  # the invented end is for the audit
    history = store.history(c13.id)
    assert history is not None
    assert "  note: Made on purpose" in audit.render(history, DEMO)
    assert '"2027-03-20T14:00"' in audit.render(history, DEMO)


def test_a_proposal_without_a_note_is_shown_as_before():
    """The facts of a database from the skeleton have no note."""
    store = MemoryStore()
    run_folder(store, DOCUMENTS)
    assert all("note" not in p.facts for p in store.proposals())
    assert signed_in(store).client.get("/proposal/1").status_code == 200


# ---------------------------------------------------------------- a recording in place of the answers


def made_changes():
    """c04: the model takes a sentence for a release, so the step differs from the label. c06: an answer in an
    envelope. c14: an unusable one."""
    rows = {r["document"]: r["answer"] for r in answer_lines(FIXED_ANSWERS)}
    c04 = json.loads(json.dumps(rows[sha256_of("c04")]))
    sentence = "Paul Muster from Auental Automation will do the work"
    c04["fields"]["vendor_release"] = {"value": "released", "quote": sentence}
    return {
        "c04": {"answer": c04, "step": "schedule"},
        "c06": {"answer": {"answer": rows[sha256_of("c06")]}},
        "c14": {"answer": {"message": []}, "step": "by_hand"},
    }


def test_a_recording_can_replace_the_answers(tmp_path):
    from intake.evaluate import run

    pack = pack_with_recording(tmp_path / "pack", **made_changes())
    # the comparison
    stored = StoredAnswers.of(pack).rows
    assert steps_of(pack) == {sha256: row["step"] for sha256, row in stored.items()}
    assert len(stored) == 16
    # the page: who answered, and the step as it is, not as the label wants it
    store = MemoryStore()
    code, lines = run_folder(store, pack.folder / "documents", StoredAnswers.of(pack), pack=pack)  # fmt: skip
    assert code == 0 and "c04.txt: proposal 4, next step schedule" in lines
    page = signed_in(store, pack=pack)
    text = page.client.get("/").text
    assert text.count("answer of the model made-model, recorded earlier") == 15
    assert text.count("answer written by hand, not by a model") == 1
    history = store.history(4)
    assert history is not None
    assert (
        "  source: answer of the model made-model, recorded earlier\n  tokens: 1000 in, 200 out\n"
        "  prompt version: intake-v1-made\n"
    ) in audit.render(history, DEMO)
    # the eval
    out: list[str] = []
    run(pack, CLOCK, {}, say=out.append)
    stored_arm = out[out.index("stored answers (16 documents)") :]
    assert "  right next step: 14 of 16" in stored_arm
    assert "  wrongly proposed schedule: 1" in stored_arm
    assert "  cost: none now, the answers of a model were recorded earlier" in stored_arm  # fmt: skip
    assert any(line.startswith("  wrong: c04: schedule, label ask") for line in stored_arm)  # fmt: skip
