"""From a folder to stored proposals: intake, stored answers, by hand, a second run."""

import os
from datetime import datetime

import psycopg
import pytest
from support import (
    CLOCK,
    DOCUMENTS,
    NOW,
    PACK,
    FixedReader,
    days,
    folder_with,
    run_folder,
)

from intake import audit
from intake.dates import BERLIN
from intake.documents import RefusedFile, read_file, read_folder
from intake.settings import clock_from_env, pack_from_env, reviewer_from_env
from intake.store import MemoryStore, proposal_hash
from intake.worker import EXPIRED


def refused(folder):
    return [(r.name, r.reason) for r in read_folder(folder).refused]


def test_what_the_intake_refuses(tmp_path):
    folder = folder_with(
        tmp_path / "in",
        {"a.txt": "x" * 20_000, "b.txt": "x" * 20_001, "c.pdf": "x", "d.txt": " \n", ".hidden": "x"},
    )  # fmt: skip
    (folder / "e.txt").write_bytes("Prüfung".encode("latin-1"))
    (folder / "f.txt").symlink_to(folder / "a.txt")
    (folder / "g").mkdir()
    (folder / "h.txt").write_bytes(b"a\x00b")
    (folder / "i.txt").write_bytes(b"x" * 80_001)
    os.mkfifo(folder / "j.txt")
    assert refused(folder) == [
        ("b.txt", "over 20000 characters"),
        ("c.pdf", "not a .txt or .md file"),
        ("d.txt", "empty"),
        ("e.txt", "not UTF-8"),
        ("f.txt", "symlink"),
        ("g", "subfolder"),
        ("h.txt", "contains a NUL character"),
        ("i.txt", "over 80000 bytes"),
        ("j.txt", "not a regular file"),
    ]
    assert [d.name for d in read_folder(folder).documents] == ["a.txt"]
    with pytest.raises(RefusedFile):
        read_file(folder / "missing.txt")
    with pytest.raises(SystemExit, match="does not exist"):
        read_folder(tmp_path / "nothing")


def test_the_demo_and_a_second_run():
    store = MemoryStore()
    code, lines = run_folder(store)
    assert (code, lines) == (
        0,
        [
            "c01.txt: proposal 1, next step schedule",
            "c05.txt: proposal 2, next step ask",
            "c08.txt: proposal 3, next step escalate",
        ],
    )
    before = store.proposals()
    assert run_folder(store) == (0, [])
    assert store.proposals() == before
    first = store.stored[1]
    assert (first.source, first.input_tokens, first.output_tokens) == ("by_hand", None, None)  # fmt: skip
    assert (first.created_at, first.clock) == (NOW, CLOCK)
    assert first.hash == proposal_hash(first.document.sha256, first.facts, "schedule", first.draft)  # fmt: skip
    # S9: the hash covers these as well
    assert first.facts["source"] == "by_hand" and first.facts["clock"] == "2027-03-01 08:00"  # fmt: skip
    assert {"summary", "hits", "open_points"} <= set(first.facts)


def test_the_same_content_under_two_names(tmp_path):
    text = (DOCUMENTS / "c01.txt").read_text("utf-8")
    folder = folder_with(tmp_path / "in", {"b.txt": text, "a.txt": text})
    store = MemoryStore()
    assert run_folder(store, folder)[1] == [
        "b.txt: the same content as a.txt, read once",
        "a.txt: proposal 1, next step schedule",
    ]


def test_no_stored_answer(tmp_path):
    store = MemoryStore()
    run_folder(store, folder_with(tmp_path / "in", {"new.txt": "Hello"}))
    (p,) = store.proposals()
    assert (p.next_step, p.draft, p.source, p.guard_result) == ("by_hand", None, None, "no_answer")  # fmt: skip
    assert p.facts["hits"] == [
        {
            "rule": "B1",
            "text": "By hand: no stored answer, use the real model for new documents",
        }
    ]
    assert p.intact


def test_a_rejected_answer_is_for_the_audit_only(tmp_path):
    store = MemoryStore()
    raw = {"doc_type": "other", "summary": "Call 555 now.", "fields": {}}
    run_folder(
        store, folder_with(tmp_path / "in", {"a.txt": "Hello"}), FixedReader(raw)
    )
    (p,) = store.proposals()
    assert (p.next_step, p.guard_result) == ("by_hand", "rejected")
    assert "555" not in str(p)
    found = store.history(1)
    assert found is not None
    text = audit.render(found)
    assert "Answer (rejected by the guard, not shown on the page)\n" in text
    assert '  |   "summary": "Call 555 now."' in text


def test_refused_files_are_stored_once(tmp_path):
    folder = folder_with(tmp_path / "in", {"a.pdf": "x"})
    store = MemoryStore()
    for _ in range(2):
        assert run_folder(store, folder)[1] == [
            "a.pdf: refused, not a .txt or .md file"
        ]
    assert [(r.name, r.reason) for r in store.refused] == [("a.pdf", "not a .txt or .md file")]  # fmt: skip


def test_one_bad_document_does_not_stop_the_others(tmp_path):
    class Broken(FixedReader):
        def read(self, doc):
            if doc.name == "a.txt":
                raise ValueError("secret detail")
            return super().read(doc)

    folder = folder_with(tmp_path / "in", {"a.txt": "one", "b.txt": "two"})
    store = MemoryStore()
    assert run_folder(store, folder, Broken(problem="off")) == (
        1,
        [
            "a.txt: failed, nothing stored (ValueError)",
            "b.txt: proposal 1, next step by_hand",
        ],
    )


def test_without_a_database_the_run_stops():
    class Gone(MemoryStore):
        def save_proposal(self, p):
            raise psycopg.OperationalError("gone")

    with pytest.raises(psycopg.OperationalError):
        run_folder(Gone())


def test_expired_proposals_are_mentioned():
    store = MemoryStore()
    run_folder(store)
    assert run_folder(store, now=NOW + days(7)) == (0, [])
    assert run_folder(store, now=NOW + days(7.01)) == (0, [EXPIRED])
    assert "./intake.sh reset" in EXPIRED


def test_settings():
    assert clock_from_env({"INTAKE_CLOCK": "2027-03-01T08:00"}) == datetime(2027, 3, 1, 8, tzinfo=BERLIN)  # fmt: skip
    assert reviewer_from_env({}) == "Demo reviewer"
    assert reviewer_from_env({"REVIEWER_NAME": " Kim\n Muster "}) == "Kim Muster"
    assert pack_from_env({"INTAKE_PACK": str(PACK.folder)}).name == "change_request"
    for missing in (clock_from_env, pack_from_env):
        with pytest.raises(SystemExit, match="error: INTAKE_"):
            missing({})
