"""The question to the shared memory, and the one way to ask it: the tool `before_you_decide` of its MCP
server, with the token of this agent. No SQL, no second try.

If there is no usable answer, the result is a `NotAsked` with a reason, and the proposal says so. What an
answer means is decided in briefing.py. The log names the kind of an error, never the token or the answer."""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from doc_triage import dates
from doc_triage.decide import Facts
from doc_triage.log import log
from doc_triage.model import ACCESS, ADVISORY
from doc_triage.text import clean, collapse

TOOL = "before_you_decide"
SECONDS = 5.0  # from connecting to the last byte
MAX_ASSETS = MAX_CVES = 10  # the limits of the tool
MAX_NAME = 100
MAX_ANSWER = 40_000  # characters

SWITCHED_OFF, NO_ANSWER, TOO_SLOW = "switched off", "no answer", "too slow"
NOT_ALLOWED, UNUSABLE = "not allowed", "unusable answer"
TOO_MANY_ASSETS = f"more than {MAX_ASSETS} assets"
_REFUSED = (401, 403, 421)  # token, origin or proxy rule, host name


@dataclass(frozen=True)
class Question:
    assets: tuple[str, ...]
    supplier: str | None = None
    cves: tuple[str, ...] = ()
    start: datetime | None = None
    end: datetime | None = None

    def arguments(self) -> dict[str, Any]:
        """As the tool takes them. What is not known is left out."""
        given = {
            "asset_ids": list(self.assets),
            "supplier": self.supplier,
            "cve_ids": list(self.cves) or None,
            "from": self.start.isoformat() if self.start else None,
            "to": self.end.isoformat() if self.end else None,
            "format": "json",
        }
        return {name: value for name, value in given.items() if value is not None}


@dataclass(frozen=True)
class NotAsked:
    reason: str


Memory = Callable[[Question], dict[str, Any] | NotAsked]


def off(_: Question) -> NotAsked:
    return NotAsked(SWITCHED_OFF)


# ---------------------------------------------------------------- the question


def names_person(name: str, person: str | None) -> bool:
    """Copy of `_names_person` in hive/sources/docs.py: the technician's name is in it, as written or word
    by word in another order. hive/tests/test_whole_way.py checks that both behave the same."""
    name, person = collapse(name).casefold(), collapse(person or "").casefold()
    if not person:
        return False
    words = {w.strip(",.;:()") for w in name.split()}
    return person in name or {w.strip(",.;:()") for w in person.split()} <= words


def supplier_of(facts: Facts) -> str | None:
    """Who sent the document, or None if it names nobody, the name also names the technician, or it is too
    long for the tool. The server writes its arguments into its log, so no person may be in them."""
    raw = facts.value("company" if facts.doc_type == ACCESS else "sender") or ""
    person = facts.value("person")
    name = clean(raw)
    if not name or len(name) > MAX_NAME:
        return None
    if names_person(raw, person) or names_person(name, clean(person or "")):
        return None
    return name


def _session(facts: Facts) -> tuple[datetime | None, datetime | None]:
    """If the clock change makes a time ambiguous: the earlier start and the later end."""
    if facts.doc_type != ACCESS:
        return None, None
    start = dates.parse_local(facts.value("start") or "")
    end = dates.parse_local(facts.value("end") or "")
    if start is None or end is None:
        return None, None
    first, last = min(dates.readings(start)), max(dates.readings(end))
    return (first, last) if first < last else (None, None)


def question(facts: Facts) -> Question | None:
    """None: nothing to ask about this document."""
    if facts.doc_type not in (ACCESS, ADVISORY) or not facts.assets:
        return None
    start, end = _session(facts)
    return Question(
        tuple(a.id for a in facts.assets),
        supplier_of(facts),
        tuple(facts.cves[:MAX_CVES]),
        start,
        end,
    )


def ask(memory: Memory, asked: Question) -> dict[str, Any] | NotAsked:
    """Part of the assets would look like all of them, so more than 10 are not asked about."""
    if len(asked.assets) > MAX_ASSETS:
        return NotAsked(TOO_MANY_ASSETS)
    return memory(asked)


# ---------------------------------------------------------------- the client


class _Problem(Exception):
    def __init__(self, reason: str):
        self.reason = reason


class McpMemory:
    """One question, one connection. The token stays in this object: the state of the graph is traced."""

    def __init__(self, url: str, token: str, seconds: float = SECONDS):
        # here and not at the top: the approver has no use for it, and loading is no part of the 5 seconds
        import mcp.client.streamable_http  # noqa: F401

        self._url, self._token, self._seconds = url, token, seconds

    def __call__(self, asked: Question) -> dict[str, Any] | NotAsked:
        """In a thread of its own, because a hanging name lookup can't be cancelled."""
        found: list[dict[str, Any] | NotAsked] = []
        thread = threading.Thread(
            target=lambda: found.append(self._ask(asked)), daemon=True
        )
        thread.start()
        thread.join(self._seconds + 0.5)
        return found[0] if found else _not_asked(TOO_SLOW, "no end")

    def _ask(self, asked: Question) -> dict[str, Any] | NotAsked:
        import anyio

        refused: list[int] = []
        try:
            text = anyio.run(self._call, asked, refused)
            return _json_object(text)
        except _Problem as exc:
            return _not_asked(exc.reason, "answer")
        except Exception as exc:  # noqa: BLE001 - without the memory the proposal is still made
            kind = _kind(exc)
            if refused:
                return _not_asked(NOT_ALLOWED, f"HTTP {refused[0]}")
            slow = isinstance(kind, TimeoutError)
            return _not_asked(TOO_SLOW if slow else NO_ANSWER, type(kind).__name__)

    async def _call(self, asked: Question, refused: list[int]) -> str:
        import anyio
        import httpx2
        from mcp import Client
        from mcp.client.streamable_http import streamable_http_client

        async def note_refusal(response: httpx2.Response) -> None:
            if response.status_code in _REFUSED:
                refused.append(response.status_code)

        with anyio.fail_after(self._seconds):
            async with (
                # trust_env: the token must not go through a proxy from the environment
                httpx2.AsyncClient(
                    headers={"Authorization": f"Bearer {self._token}"},
                    timeout=self._seconds,
                    trust_env=False,
                    follow_redirects=False,
                    event_hooks={"response": [note_refusal]},
                ) as http,
                Client(streamable_http_client(self._url, http_client=http)) as client,
            ):
                result = await client.call_tool(TOOL, asked.arguments())
        if result.is_error:
            raise _Problem(NO_ANSWER)
        texts = [b.text for b in result.content if b.type == "text"]
        if len(texts) != 1 or len(result.content) != 1:
            raise _Problem(UNUSABLE)
        return texts[0]


def _json_object(text: str) -> dict[str, Any]:
    if len(text) > MAX_ANSWER:
        raise _Problem(UNUSABLE)
    try:
        found = json.loads(text)
    except (ValueError, RecursionError):
        raise _Problem(UNUSABLE) from None
    if not isinstance(found, dict):
        raise _Problem(UNUSABLE)
    return found


def _kind(exc: BaseException) -> BaseException:
    """The first single error in a group."""
    while isinstance(exc, BaseExceptionGroup):
        exc = exc.exceptions[0]
    return exc


def _not_asked(reason: str, kind: str) -> NotAsked:
    log(f"shared memory not asked: {reason} ({kind})")
    return NotAsked(reason)


def memory_from_env(env: Mapping[str, str] | None = None) -> Memory:
    """Switched off unless both settings are there."""
    env = os.environ if env is None else env
    names = ("DOCS_MEMORY_URL", "DOCS_MEMORY_TOKEN")
    url, token = ((env.get(n) or "").strip() for n in names)
    if missing := [n for n, value in zip(names, (url, token)) if not value]:
        log(f"{' and '.join(missing)} not set: the shared memory is not asked")
        return off
    return McpMemory(url, token)
