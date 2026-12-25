"""Fakes for the two entry points: an inbox, a model, Telegram, the plant database and a fixed clock.

All documents are made up."""

from __future__ import annotations

import io
import json
import re
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from doc_triage.approver import Approver
from doc_triage.dates import BERLIN
from doc_triage.evals.cases import fixture_findings, intake_time, load_cases
from doc_triage.inventory import load_inventory
from doc_triage.memory import Memory, off
from doc_triage.model import Answer, Outcome
from doc_triage.run import run_triage
from doc_triage.store import DryRunStore, MemoryStore
from doc_triage.telegram import Bot

REPO = Path(__file__).resolve().parents[3]
INVENTORY_FILE = REPO / "agents" / "cve_triage" / "inventory" / "plant-estate.yaml"
INVENTORY = load_inventory(INVENTORY_FILE)
CASES = {c.id: c for c in load_cases()}
TOKEN = "123:SECRETTOKEN"
APPROVER_ID, CHAT_ID = 4711, 42
NOW = datetime(2027, 1, 15, 8, 0, tzinfo=BERLIN)


def facts(**fields: tuple[str, str | None] | None) -> dict[str, Any]:
    return {k: {"value": v[0], "quote": v[1]} if v else None for k, v in fields.items()}


def advisory(summary: str, **fields: tuple[str, str | None] | None) -> dict[str, Any]:
    empty = dict.fromkeys(("sender", "product", "affected_versions", "fix"))
    return {
        "doc_type": "advisory",
        "summary": summary,
        "advisory": facts(**{**empty, **fields}),
        "access_request": None,
    }


def access(summary: str, **fields: tuple[str, str | None] | None) -> dict[str, Any]:
    empty = dict.fromkeys(
        ("company", "person", "purpose", "start", "end", "permanent", "path")
    )
    return {
        "doc_type": "access_request",
        "summary": summary,
        "advisory": None,
        "access_request": facts(**{**empty, **fields}),
    }


def other(summary: str) -> dict[str, Any]:
    return {
        "doc_type": "other",
        "summary": summary,
        "advisory": None,
        "access_request": None,
    }


def outcome(answer: dict[str, Any], doc_id: str = "0" * 16) -> Outcome:
    a = Answer.model_validate({"doc_id": doc_id, **answer})
    return Outcome(a, raw=a.model_dump(), input_tokens=1000, output_tokens=100)


class FakeReader:
    """Answers from a table by document text."""

    model = "fake:model"

    def __init__(self, answers: dict[str, dict[str, Any] | Outcome]):
        self.answers = answers
        self.seen: list[str] = []

    def __call__(self, doc_id: str, text: str) -> Outcome:
        self.seen.append(text)
        a = self.answers.get(text, other("A document."))
        return a if isinstance(a, Outcome) else outcome(a, doc_id)


class DownReader:
    model = "fake:model"

    def __call__(self, doc_id: str, text: str) -> Outcome:
        return Outcome(None, "APIConnectionError: down", answered=False)


class Telegram:
    """Records every call. `fail` = names of methods that are refused, with the HTTP status."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.fail: dict[str, tuple[int, str]] = {}
        self.queue: list[dict[str, Any]] = []  # updates not confirmed yet
        self.slept: list[float] = []
        self.next_id = 100
        self.bot = Bot(
            TOKEN,
            str(CHAT_ID),
            httpx.Client(transport=httpx.MockTransport(self.handler)),
            self.slept.append,
        )

    def handler(self, request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        content = request.content.decode()
        is_json = request.headers["content-type"].startswith("application/json")
        body = json.loads(content) if is_json else {"multipart": content}
        self.calls.append((method, body))
        if method in self.fail:
            status, text = self.fail[method]
            return httpx.Response(status, json={"ok": False, "description": text})
        return httpx.Response(
            200, json={"ok": True, "result": self._result(method, body)}
        )

    def _result(self, method: str, body: dict[str, Any]) -> Any:
        if method == "getUpdates":
            offset = body.get("offset")
            if offset is not None:
                self.queue = [u for u in self.queue if u["update_id"] >= offset]
            return self.queue
        if method == "answerCallbackQuery":
            return True
        self.next_id += 1
        if method == "sendMediaGroup":
            self.next_id += 1
            return [{"message_id": self.next_id - 1}, {"message_id": self.next_id}]
        return {"message_id": self.next_id}

    def bodies(self, method: str) -> list[dict[str, Any]]:
        return [b for m, b in self.calls if m == method]

    @property
    def methods(self) -> list[str]:
        return [m for m, _ in self.calls]

    def buttons(self, n: int = -1) -> dict[str, str]:
        """The button data of a sent proposal: {"approve": ..., "reject": ...}."""
        row = self.bodies("sendMessage")[n]["reply_markup"]["inline_keyboard"][0]
        return dict(zip(("approve", "reject"), (b["callback_data"] for b in row)))


def fill_inbox(folder: Path, texts: dict[str, str]) -> Path:
    folder.mkdir(exist_ok=True)
    for name, text in texts.items():
        (folder / name).write_bytes(text.encode())
    return folder


def triage(
    store: Any,
    inbox: Path,
    reader: Any,
    telegram: Telegram | None = None,
    now: datetime = NOW,
    findings: Any = fixture_findings,
    memory: Memory = off,
) -> int:
    """Run the triage job; returns the exit code."""
    return run_triage(
        store,
        inbox,
        reader,
        INVENTORY,
        findings,
        (telegram or Telegram()).bot,
        lambda: now,
        memory=memory,
    )


def dry_run(
    store: Any,
    inbox: Path,
    reader: Any,
    findings: Any = fixture_findings,
    intake: Callable[[Any], datetime] | None = None,
    memory: Memory = off,
) -> str:
    out = io.StringIO()
    code = run_triage(
        DryRunStore(store),
        inbox,
        reader,
        INVENTORY,
        findings,
        None,
        lambda: NOW,
        dry_run=True,
        intake_time=intake or (lambda d: intake_time(d.text)),
        memory=memory,
        out=out,
    )
    assert code == 0
    return out.getvalue()


class Clock:
    def __init__(self, now: datetime = NOW):
        self.now = now

    def __call__(self) -> datetime:
        return self.now


def approver(store: Any, telegram: Telegram, clock: Clock) -> Approver:
    return Approver(store, telegram.bot, APPROVER_ID, clock)


def tap(
    data: str,
    update_id: int = 1,
    user: int = APPROVER_ID,
    chat: int = CHAT_ID,
    message_id: int = 103,
) -> dict[str, Any]:
    return {
        "update_id": update_id,
        "callback_query": {
            "id": f"tap-{update_id}",
            "from": {"id": user},
            "message": {"message_id": message_id, "chat": {"id": chat}, "date": 0},
            "data": data,
        },
    }


def reply(
    text: str,
    update_id: int = 50,
    to: int | None = 103,
    user: int = APPROVER_ID,
    chat: int = CHAT_ID,
) -> dict[str, Any]:
    message: dict[str, Any] = {
        "message_id": 900,
        "from": {"id": user},
        "chat": {"id": chat},
        "text": text,
    }
    if to is not None:
        message["reply_to_message"] = {"message_id": to}
    return {"update_id": update_id, "message": message}


def visible(message: str) -> str:
    return re.sub(r"<[^>]*>", "", message)


def days(n: float) -> timedelta:
    return timedelta(days=n)


__all__ = ["MemoryStore"]
