"""The model provider in a test: the real SDK and the real LangChain class, with a made answer in place of the
network. So retries, error types and token counts take their real way."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import anthropic
import httpx2

from intake.model import ModelReader, chat_model
from intake.pack import Pack

KEY = "sk-ant-made-up-secret"
PROVIDER_TEXT = "text of the provider"  # never passed on
Step = Callable[[httpx2.Request], httpx2.Response]


def message(content: list[dict[str, Any]], stop_reason: str = "tool_use") -> Step:
    body = {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-haiku-5-5",
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 1200, "output_tokens": 340},
    }
    return lambda request: httpx2.Response(200, json=body)


def answers(raw: Any, stop_reason: str = "tool_use") -> Step:
    """The model fills in the tool with `raw`."""
    block = {"type": "tool_use", "id": "t1", "name": "document_facts", "input": raw}
    return message([block], stop_reason)


def status(code: int) -> Step:
    """An error whose text must not appear anywhere."""
    error = {"type": "error", "message": PROVIDER_TEXT}
    return lambda request: httpx2.Response(code, json={"type": "error", "error": error})


def fails(error: type[httpx2.TransportError]) -> Step:
    def step(request: httpx2.Request) -> httpx2.Response:
        raise error(PROVIDER_TEXT, request=request)

    return step


class Provider:
    """Gives one step after the other; the last one stays."""

    def __init__(self, *steps: Step):
        self._steps = list(steps)
        self.requests: list[dict[str, Any]] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        assert KEY in str(request.headers.raw)  # the header has changed with the SDK
        self.requests.append(json.loads(request.content))
        step = self._steps.pop(0) if len(self._steps) > 1 else self._steps[0]
        return step(request)

    def reader(self, pack: Pack) -> ModelReader:
        client = anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(self))
        chat = chat_model("claude-haiku-5-5", api_key=KEY, http_client=client)
        return ModelReader(pack, "claude-haiku-5-5", chat)
