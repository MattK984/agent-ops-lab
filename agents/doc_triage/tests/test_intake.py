"""The inbox: what is read, what is refused, and that one bad file stops nothing."""

import hashlib
import os

import pytest
from support import NOW, FakeReader, MemoryStore, Telegram, fill_inbox, triage

from doc_triage.intake import read_inbox


def refused(folder):
    return {r.name: r.reason for r in read_inbox(folder).refused}


def test_every_rule_has_a_reason(tmp_path):
    inbox = fill_inbox(
        tmp_path / "in",
        {
            "ok.txt": "fine",
            "ok.MD": "also fine",
            "long.txt": "x" * 20_001,
            "empty.txt": "",
            "blank.md": " \n",
        },
    )
    (inbox / "latin.txt").write_bytes("Prüfung".encode("latin-1"))
    (inbox / "nul.txt").write_bytes(b"a\x00b")
    (inbox / "big.txt").write_bytes(b"\xff" * 80_001)  # refused without decoding it
    (inbox / "offer.pdf").write_bytes(b"%PDF")
    (inbox / "sub").mkdir()
    (inbox / "sub" / "inner.txt").write_text("not read")
    (inbox / "link.txt").symlink_to(inbox / "ok.txt")
    os.mkfifo(inbox / "pipe.txt")
    (inbox / ".gitkeep").touch()
    assert [d.name for d in read_inbox(inbox).documents] == ["ok.MD", "ok.txt"]
    assert refused(inbox) == {
        "long.txt": "over 20000 characters",
        "empty.txt": "empty",
        "blank.md": "empty",
        "latin.txt": "not UTF-8",
        "nul.txt": "contains a NUL character",
        "big.txt": "over 80000 bytes",
        "offer.pdf": "not a .txt or .md file",
        "sub": "subfolder",
        "link.txt": "symlink",
        "pipe.txt": "not a regular file",
    }


def test_limits_are_inclusive_and_a_byte_order_mark_is_fine(tmp_path):
    inbox = fill_inbox(tmp_path / "in", {"a.txt": "ü" * 20_000})
    (inbox / "b.txt").write_bytes(b"\xef\xbb\xbfHello")
    a, b = read_inbox(inbox).documents
    assert (len(a.text), b.text) == (20_000, "Hello")
    # the hash covers the raw bytes
    assert b.sha256 == hashlib.sha256(b"\xef\xbb\xbfHello").hexdigest()


def test_a_missing_inbox_stops_the_run(tmp_path):
    with pytest.raises(SystemExit, match="is not a folder"):
        read_inbox(tmp_path / "nowhere")


def test_refused_files_are_in_the_run_and_do_not_stop_the_others(tmp_path, capsys):
    inbox = fill_inbox(tmp_path / "in", {"a.txt": "", "b.txt": "A letter."})
    store, telegram = MemoryStore(), Telegram()
    assert triage(store, inbox, FakeReader({}), telegram) == 0
    (run,) = store.runs
    assert [(r.name, r.reason) for r in run["refused"]] == [("a.txt", "empty")]
    assert run["status"] == "ok"
    assert len(store.proposals) == 1
    assert "file='a.txt' refused: empty" in capsys.readouterr().err
    assert "a.txt" not in str(telegram.calls)


def test_same_content_is_one_document_and_never_triaged_twice(tmp_path):
    inbox = fill_inbox(tmp_path / "in", {"b.txt": "Same.", "a.txt": "Same."})
    store, telegram, reader = MemoryStore(), Telegram(), FakeReader({})
    assert triage(store, inbox, reader, telegram) == 0
    assert [p.document.name for p in store.proposals.values()] == ["a.txt"]
    calls = len(telegram.calls)
    fill_inbox(inbox, {"c.txt": "Same."})
    assert triage(store, inbox, reader, telegram) == 0
    assert (len(reader.seen), len(store.proposals), len(telegram.calls)) == (
        1,
        1,
        calls,
    )


def test_an_empty_inbox_sends_nothing(tmp_path):
    telegram = Telegram()
    assert (
        triage(
            MemoryStore(),
            fill_inbox(tmp_path / "in", {}),
            FakeReader({}),
            telegram,
            NOW,
        )
        == 0
    )
    assert telegram.calls == []
