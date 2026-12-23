"""Telegram delivery of the news digest. Small copy of cve_triage/notify.py with one difference: the
HTML is never cut. Telegram counts the text after parsing the HTML, and a cut could split a tag.

The token is part of every Bot API URL, so errors carry the type and the API's description only."""

from __future__ import annotations

import html
import os
import re
from typing import Any

import httpx

from news_digest.outbox import MAX_ATTEMPTS
from news_digest.store import Store

API = "https://api.telegram.org"
MAX_TEXT = 4096  # visible characters of a message
MAX_CAPTION = 1024  # visible characters of a file caption


class NotifyError(RuntimeError):
    """Delivery failed; the message never contains the bot token."""


def visible_length(text: str) -> int:
    """What Telegram counts: the text without tags, entities resolved, in UTF-16 units."""
    plain = html.unescape(re.sub(r"<[^>]*>", "", text))
    return len(plain.encode("utf-16-le")) // 2


class TelegramNotifier:
    def __init__(
        self,
        token: str,
        chat_id: str,
        client: httpx.Client | None = None,
        api: str = API,
    ):
        self._token = token
        self.chat_id = chat_id
        self._client = client or httpx.Client(timeout=20)
        self._api = api

    @classmethod
    def from_env(cls) -> TelegramNotifier | None:
        token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
        chat = (os.getenv("TELEGRAM_CHAT_ID") or "").strip()
        return cls(token, chat) if token and chat else None

    def _call(self, method: str, **kwargs: Any) -> int:
        try:
            r = self._client.post(f"{self._api}/bot{self._token}/{method}", **kwargs)
            body = r.json()
            if body.get("ok"):
                return body["result"]["message_id"]
        except (
            httpx.HTTPError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
        ) as exc:
            raise NotifyError(f"telegram {method}: {type(exc).__name__}") from None
        desc = str(body.get("description", f"HTTP {r.status_code}"))
        raise NotifyError(f"telegram {method}: {desc.replace(self._token, '***')}")

    def send_message(self, text: str) -> int:
        return self._call(
            "sendMessage",
            data={
                "chat_id": self.chat_id,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": "true",
            },
        )

    def send_document(self, filename: str, content: bytes, caption: str = "") -> int:
        return self._call(
            "sendDocument",
            data={"chat_id": self.chat_id, "caption": caption, "parse_mode": "HTML"},
            files={"document": (filename, content, "text/markdown")},
        )


def send(notifier: TelegramNotifier, n: dict[str, Any]) -> int:
    """The text on the file if it fits, otherwise message and file. If the message goes out and the
    file fails, a retry sends both again (a duplicate beats a gap)."""
    document = n["document"].encode()
    if visible_length(n["caption"]) <= MAX_CAPTION:
        return notifier.send_document(n["filename"], document, n["caption"])
    mid = notifier.send_message(n["caption"])
    notifier.send_document(n["filename"], document)
    return mid


def flush(store: Store, notifier: TelegramNotifier) -> dict[str, int]:
    """Send every pending notification, oldest first, one attempt each."""
    counts = {"sent": 0, "pending": 0, "failed": 0}
    for n in store.outbox.pending():
        try:
            mid = send(notifier, n)
        except NotifyError as exc:
            give_up = n["attempts"] + 1 >= MAX_ATTEMPTS
            store.outbox.record(n["id"], error=str(exc), give_up=give_up)
            counts["failed" if give_up else "pending"] += 1
            continue
        store.outbox.record(n["id"], message_id=mid)
        for digest_id in n["ref_ids"]:
            store.mark_delivered(digest_id)
        counts["sent"] += 1
    return counts
