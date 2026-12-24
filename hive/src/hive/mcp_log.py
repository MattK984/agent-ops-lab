"""What the MCP server writes to its log. Never an answer and never a token, also not one that a client sends in
the wrong place."""

from __future__ import annotations

import json
import logging
import re
import sys
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any

from hive import times
from hive.text import clean

MAX_ARGUMENTS = 500
MAX_MESSAGE = 300
REFUSAL_SECONDS = 60.0


def _print(text: str) -> None:
    print(text, flush=True)


class QuestionLog:
    """One line per question on stdout, and at most one line per minute for each kind of refused request."""

    def __init__(
        self,
        tokens: Iterable[str] = (),
        write: Callable[[str], None] = _print,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._tokens = re.compile("|".join(tokens) or r"(?!)", re.IGNORECASE)
        self._write = write
        self._clock = clock
        self._refused: dict[
            str, tuple[float, int]
        ] = {}  # kind -> last line, since then

    def safe(self, text: str, limit: int) -> str:
        """One line without tokens and control characters."""
        text = clean(self._tokens.sub("(token)", text))
        return text if len(text) <= limit else text[:limit] + "..."

    def write(
        self,
        client: str,
        tool: str,
        arguments: dict[str, Any],
        outcome: str,
        size: int,
        milliseconds: int,
    ) -> None:
        # ASCII: a character that hides or reverses text is written as its number
        given = self.safe(json.dumps(arguments), MAX_ARGUMENTS)
        name = self.safe(json.dumps(tool)[1:-1], 60)
        self._write(
            f"{times.iso(datetime.now(UTC))} client={client} tool={name} arguments={given} "
            f"result={outcome} size={size} ms={milliseconds}"
        )

    def refused(self, kind: str) -> None:
        """A request that never became a question. What was sent is not written."""
        now = self._clock()
        last, more = self._refused.get(kind, (None, 0))
        if last is not None and now - last < REFUSAL_SECONDS:
            self._refused[kind] = (last, more + 1)
            return
        self._refused[kind] = (now, 0)
        since = f" ({more} more since the last line)" if more else ""
        self._write(f"{times.iso(datetime.now(UTC))} request refused: {kind}{since}")


class LibraryLog(logging.Handler):
    """Warnings of the SDK and the web server as one line on stderr. Without the stack trace: it could contain
    arguments or rows."""

    def __init__(self, questions: QuestionLog) -> None:
        super().__init__(logging.WARNING)
        self.questions = questions

    def emit(self, record: logging.LogRecord) -> None:
        text = f"hive: {record.name}: {record.getMessage()}"
        if record.exc_info and record.exc_info[0]:
            text += f" ({record.exc_info[0].__name__})"
        print(self.questions.safe(text, MAX_MESSAGE), file=sys.stderr, flush=True)
