"""What several tests need: the pack, an answer, a run in memory, a signed-in page."""

from __future__ import annotations

import atexit
import json
import re
import shutil
import tempfile
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from starlette.testclient import TestClient

from intake import guard, rules
from intake.answer import HAND_WRITTEN, Outcome, StoredAnswers, answer_lines
from intake.dates import BERLIN
from intake.documents import Document, read_file
from intake.mode import DEMO, Mode
from intake.pack import Pack, load_pack
from intake.store import MemoryStore
from intake.web.app import create_app
from intake.worker import Stopped, run

ROOT = Path(__file__).parent.parent
PACK = load_pack(ROOT / "packs" / "change_request")
VISIT = load_pack(Path(__file__).parent / "visit_pack")
ALL_DOCUMENTS = PACK.folder / "documents"
SEEN_DOCUMENTS = PACK.folder / "seen" / "documents"
UNSEEN_DOCUMENTS = PACK.folder / "unseen" / "documents"
# Answers written by hand that never change, for every test that is not about the answers of the pack: a recording
# of the real model replaces those. Most tests need three documents only: c01, c05 and c08
FIXED_ANSWERS = Path(__file__).parent / "data" / "answers.jsonl"
DOCUMENTS = Path(tempfile.mkdtemp(prefix="intake-documents-"))
atexit.register(shutil.rmtree, DOCUMENTS, ignore_errors=True)
for _name in ("c01.txt", "c05.txt", "c08.txt"):
    shutil.copyfile(ALL_DOCUMENTS / _name, DOCUMENTS / _name)
CLOCK = datetime(2027, 3, 1, 8, 0, tzinfo=BERLIN)
NOW = datetime(2026, 12, 28, 9, 30, tzinfo=UTC)
CODE = "right-code"
ADDRESS = "http://127.0.0.1:4030"


def days(n: float) -> timedelta:
    return timedelta(days=n)


def document(text: str, name: str = "a.txt") -> Document:
    import hashlib

    return Document(hashlib.sha256(text.encode()).hexdigest(), name, text)


def outcome(raw: Any) -> Outcome:
    return Outcome(raw, HAND_WRITTEN)


class FixedReader:
    """Gives the same answer to every document, or none."""

    calls_model = False

    def __init__(self, raw: Any = None, problem: str | None = None):
        self.outcome = Outcome(raw, HAND_WRITTEN if raw else None, problem)
        self.seen: list[str] = []

    def read(self, doc: Document) -> Outcome:
        self.seen.append(doc.name)
        return self.outcome


class MadeReader:
    """In place of the real model: the fixed answers, with a model name and tokens. `problems`: name of a document
    -> no answer, with this reason."""

    calls_model = True

    def __init__(self, problems: dict[str, str] | None = None):
        self._stored, self._problems = StoredAnswers(FIXED_ANSWERS), problems or {}

    def read(self, doc: Document) -> Outcome:
        if problem := self._problems.get(doc.name):
            return Outcome(
                None, "made-model", problem=problem, prompt_version="intake-v1-made"
            )
        return replace(
            self._stored.read(doc),
            source="made-model",
            prompt_version="intake-v1-made",
            input_tokens=1000,
            output_tokens=200,
        )


def stored_answers(pack: Pack = PACK) -> StoredAnswers:
    return StoredAnswers(FIXED_ANSWERS) if pack is PACK else StoredAnswers.of(pack)


def sha256_of(name: str) -> str:
    """Of an example document, by its id."""
    return read_file(ALL_DOCUMENTS / f"{name}.txt").sha256


def pack_with_recording(folder: Path, **changes: dict[str, Any]) -> Pack:
    """A copy of the pack with a made recording in place of its answers. `changes`: id of a document -> other
    values in its line."""
    shutil.copytree(PACK.folder, folder)
    by_hash = {sha256_of(name): more for name, more in changes.items()}
    lines = [
        json.dumps(
            row
            | {"source": "made-model", "prompt_version": "intake-v1-made"}
            | {"input_tokens": 1000, "output_tokens": 200}
            | by_hash.get(row["document"], {}),
            ensure_ascii=False,
        )
        for row in answer_lines(FIXED_ANSWERS)
    ]
    (folder / "answers.jsonl").write_text("\n".join(lines) + "\n", "utf-8")
    return load_pack(folder)


def run_folder(
    store: Any,
    folder: Path = DOCUMENTS,
    reader: Any = None,
    pack: Pack = PACK,
    now: datetime = NOW,
    clock: datetime = CLOCK,
    mode: Mode = DEMO,
    tracing: bool = False,
) -> tuple[int, list[str]]:
    """The exit code and what the terminal shows; the reason of a stop is the last line."""
    lines: list[str] = []
    try:
        code = run(
            pack,
            folder,
            reader or stored_answers(pack),
            store,
            None if mode.real else clock,
            lambda: now,
            lines.append,
            mode=mode,
            tracing=tracing,
        )
    except Stopped as exc:
        return 1, [*lines, f"error: {exc}"]
    return code, lines


def folder_with(path: Path, files: dict[str, str]) -> Path:
    path.mkdir(exist_ok=True)
    for name, text in files.items():
        (path / name).write_text(text, "utf-8")
    return path


class Page:
    """The page in a test client, with a clock that a test can move."""

    def __init__(
        self,
        store: Any,
        pack: Pack = PACK,
        reviewer: str = "Kim Muster",
        mode: Mode = DEMO,
    ):
        self.store = store
        self.now = NOW
        self.app = create_app(
            store,
            pack,
            mode=mode,
            clock=None if mode.real else CLOCK,
            code=CODE,
            reviewer=reviewer,
            now=lambda: self.now,
        )
        self.client = self.browser()

    def browser(self) -> TestClient:
        return TestClient(self.app, base_url=ADDRESS, follow_redirects=False)

    def sign_in(self, code: str = CODE, **headers: str) -> Any:
        return self.client.post("/code", data={"code": code}, headers=headers)

    def form(self, number: int) -> dict[str, str]:
        """Token and hash as the page has them in its forms."""
        text = self.client.get(f"/proposal/{number}").text
        found = dict(re.findall(r'name="(token|hash)" value="([^"]*)"', text))
        return found

    def decide(self, number: int, verdict: str, **changes: Any) -> Any:
        headers = changes.pop("headers", {})
        data = {**self.form(number), "verdict": verdict, **changes}
        data = {k: v for k, v in data.items() if v is not None}
        return self.client.post(
            f"/proposal/{number}/decision", data=data, headers=headers
        )


def signed_in(store: Any, **more: Any) -> Page:
    page = Page(store, **more)
    assert page.sign_in().status_code == 303
    return page


def demo_page() -> Page:
    """Three documents of the demo: 1 = c01, 2 = c05, 3 = c08."""
    store = MemoryStore()
    assert run_folder(store)[0] == 0
    return signed_in(store)


def result_of(text: str, raw: Any, clock: datetime = CLOCK) -> tuple[Any, Any]:
    """Guard, facts and rules for one document: the case and the result."""
    doc, given = document(text), outcome(raw)
    verdict = guard.check(PACK, text, given)
    assert verdict.reasons == ()
    assert given.answer is not None
    case = rules.collect(PACK, doc, given.answer, clock)
    return case, rules.choose(PACK, case)
