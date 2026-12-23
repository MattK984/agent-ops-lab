"""The approval bot's side of the Telegram Bot API. A bot of its own: only one program can read a bot's
updates, and its token must not reach the other jobs.

The token is part of every Bot API URL, so errors carry the type and the API's description only."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from typing import Any

import httpx

API = "https://api.telegram.org"
MAX_WAIT = 60  # seconds; a longer "retry after" is left to the next run
POLL_SECONDS = 50


class TelegramError(RuntimeError):
    """A call failed; the text never contains the bot token. `status` is None without an answer."""

    def __init__(self, text: str, status: int | None = None):
        super().__init__(text)
        self.status = status


class Bot:
    def __init__(
        self,
        token: str,
        chat_id: str,
        client: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self._token = token
        self.chat_id = chat_id
        self._client = client or httpx.Client(timeout=20)
        self._sleep = sleep

    @classmethod
    def from_env(cls) -> Bot | None:
        token = (os.getenv("DOCS_BOT_TOKEN") or "").strip()
        chat = (os.getenv("DOCS_APPROVER_CHAT_ID") or "").strip()
        return cls(token, chat) if token and chat else None

    def _post(self, method: str, **kwargs: Any) -> tuple[int, dict[str, Any]]:
        try:
            r = self._client.post(f"{API}/bot{self._token}/{method}", **kwargs)
            body = r.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise TelegramError(f"telegram {method}: {type(exc).__name__}") from None
        if not isinstance(body, dict):
            raise TelegramError(f"telegram {method}: unexpected answer")
        return r.status_code, body

    def _call(self, method: str, **kwargs: Any) -> Any:
        status, body = self._post(method, **kwargs)
        wait = (body.get("parameters") or {}).get("retry_after")
        if not body.get("ok") and isinstance(wait, int) and 0 <= wait <= MAX_WAIT:
            self._sleep(
                wait
            )  # many documents in one morning: Telegram asks to slow down
            status, body = self._post(method, **kwargs)
        if body.get("ok") and "result" in body:
            return body["result"]
        text = str(body.get("description", f"HTTP {status}"))
        raise TelegramError(
            f"telegram {method}: {text.replace(self._token, '***')}", status
        )

    def _message_id(self, method: str, result: Any) -> int:
        try:
            return int(
                (result[0] if isinstance(result, list) else result)["message_id"]
            )
        except (IndexError, KeyError, TypeError, ValueError):
            raise TelegramError(f"telegram {method}: unexpected answer") from None

    # ------------------------------------------------ the triage job

    def send_files(self, files: list[tuple[str, bytes]]) -> int:
        """Files as one group; returns the id of its first message."""
        media = [
            {"type": "document", "media": f"attach://file{n}"}
            for n in range(len(files))
        ]
        result = self._call(
            "sendMediaGroup",
            data={"chat_id": self.chat_id, "media": json.dumps(media)},
            files={
                f"file{n}": (name, content, "text/plain")
                for n, (name, content) in enumerate(files)
            },
        )
        return self._message_id("sendMediaGroup", result)

    def send_proposal(self, text: str, reply_to: int, buttons: dict[str, str]) -> int:
        """The message with its buttons (label -> data), as a reply to the files."""
        keyboard = [[{"text": t, "callback_data": d} for t, d in buttons.items()]]
        result = self._call(
            "sendMessage",
            json={
                "chat_id": self.chat_id,
                "text": text,
                "parse_mode": "HTML",
                "link_preview_options": {"is_disabled": True},
                "reply_parameters": {"message_id": reply_to},
                "reply_markup": {"inline_keyboard": keyboard},
            },
        )
        return self._message_id("sendMessage", result)

    # ------------------------------------------------ the approver

    def get_updates(self, offset: int | None) -> list[dict[str, Any]]:
        """Taps and messages only. Waits up to POLL_SECONDS; `offset` confirms all earlier updates."""
        body: dict[str, Any] = {
            "timeout": POLL_SECONDS,
            "allowed_updates": ["callback_query", "message"],
        }
        if offset is not None:
            body["offset"] = offset
        result = self._call("getUpdates", json=body, timeout=POLL_SECONDS + 10)
        return result if isinstance(result, list) else []

    def answer_tap(self, tap_id: str, text: str) -> None:
        self._call(
            "answerCallbackQuery", json={"callback_query_id": tap_id, "text": text}
        )

    def send_draft(self, filename: str, content: bytes, caption: str) -> None:
        self._call(
            "sendDocument",
            data={"chat_id": self.chat_id, "caption": caption},
            files={"document": (filename, content, "text/plain")},
        )

    def edit_message(self, message_id: int, text: str) -> None:
        """Replace the text; without a keyboard in the call the buttons go away."""
        self._call(
            "editMessageText",
            json={
                "chat_id": self.chat_id,
                "message_id": message_id,
                "text": text,
                "parse_mode": "HTML",
                "link_preview_options": {"is_disabled": True},
            },
        )
