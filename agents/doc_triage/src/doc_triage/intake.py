"""The inbox: `.txt` and `.md` files, UTF-8, at most 20,000 characters, no symlinks, no subfolders.

A file that breaks a rule is refused with a reason and does not stop the others. Hidden files are
skipped. A document is identified by the SHA-256 of its raw bytes."""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from doc_triage.text import storable

MAX_BYTES = 80_000
MAX_CHARACTERS = 20_000
SUFFIXES = (".txt", ".md")


@dataclass(frozen=True)
class Document:
    sha256: str
    name: str
    text: str

    @property
    def doc_id(self) -> str:
        return self.sha256[:16]


@dataclass(frozen=True)
class Refused:
    name: str
    reason: str


@dataclass
class Inbox:
    documents: list[Document] = field(default_factory=list)
    refused: list[Refused] = field(default_factory=list)


class RefusedFile(ValueError):
    """The file breaks a rule of the inbox."""


def _read_bytes(path: Path) -> bytes:
    # the checks run on the opened file, so it cannot be swapped in between
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RefusedFile("not a regular file")
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise RefusedFile(f"over {MAX_BYTES} bytes")
    return data


def read_file(path: Path) -> Document:
    if path.is_symlink():
        raise RefusedFile("symlink")
    if path.is_dir():
        raise RefusedFile("subfolder")
    if path.suffix.lower() not in SUFFIXES:
        raise RefusedFile("not a .txt or .md file")
    try:
        data = _read_bytes(path)
    except OSError as exc:
        raise RefusedFile(f"cannot be read ({type(exc).__name__})") from None
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise RefusedFile("not UTF-8") from None
    if not text.strip():
        raise RefusedFile("empty")
    if len(text) > MAX_CHARACTERS:
        raise RefusedFile(f"over {MAX_CHARACTERS} characters")
    if "\x00" in text:
        raise RefusedFile("contains a NUL character")
    return Document(hashlib.sha256(data).hexdigest(), _shown_name(path), text)


def _shown_name(path: Path) -> str:
    return str(storable(path.name))


def read_inbox(folder: Path) -> Inbox:
    """Every file by name. Two files with the same content are one document, the first by name."""
    if not folder.is_dir():
        raise SystemExit(f"the inbox {folder} is not a folder")
    inbox = Inbox()
    seen: set[str] = set()
    for path in sorted(folder.iterdir(), key=lambda p: p.name):
        if path.name.startswith("."):
            continue
        try:
            document = read_file(path)
        except RefusedFile as exc:
            inbox.refused.append(Refused(_shown_name(path), str(exc)))
            continue
        if document.sha256 not in seen:
            seen.add(document.sha256)
            inbox.documents.append(document)
    return inbox
