"""What several tests need: the pack, an answer, a run in memory, a signed-in page."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from starlette.testclient import TestClient

from intake import guard, rules
from intake.answer import HAND_WRITTEN, Outcome, StoredAnswers
from intake.dates import BERLIN
from intake.documents import Document
from intake.pack import Pack, load_pack
from intake.store import MemoryStore
from intake.web.app import create_app
from intake.worker import run

ROOT = Path(__file__).parent.parent
PACK = load_pack(ROOT / "packs" / "change_request")
DOCUMENTS = PACK.folder / "documents"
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

    def __init__(self, raw: Any = None, problem: str | None = None):
        self.outcome = Outcome(raw, HAND_WRITTEN if raw else None, problem)
        self.seen: list[str] = []

    def read(self, doc: Document) -> Outcome:
        self.seen.append(doc.name)
        return self.outcome


def stored_answers(pack: Pack = PACK) -> StoredAnswers:
    return StoredAnswers(pack.folder / "answers.jsonl")


def run_folder(
    store: Any,
    folder: Path = DOCUMENTS,
    reader: Any = None,
    pack: Pack = PACK,
    now: datetime = NOW,
    clock: datetime = CLOCK,
) -> tuple[int, list[str]]:
    lines: list[str] = []
    code = run(
        pack,
        folder,
        reader or stored_answers(pack),
        store,
        clock,
        lambda: now,
        lines.append,
    )
    return code, lines


def folder_with(path: Path, files: dict[str, str]) -> Path:
    path.mkdir(exist_ok=True)
    for name, text in files.items():
        (path / name).write_text(text, "utf-8")
    return path


class Page:
    """The page in a test client, with a clock that a test can move."""

    def __init__(self, store: Any, pack: Pack = PACK, reviewer: str = "Kim Muster"):
        self.store = store
        self.now = NOW
        self.app = create_app(
            store, pack, clock=CLOCK, code=CODE, reviewer=reviewer, now=lambda: self.now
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
    """The three documents of the demo: 1 = c01, 2 = c05, 3 = c08."""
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
