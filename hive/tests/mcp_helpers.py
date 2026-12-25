"""An MCP server on made-up or sample data, and clients for it."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import anyio
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.types import CallToolResult
from sample_hive import NOW, SUPPLIERS

from hive.mcp_http import Access, app
from hive.mcp_log import QuestionLog
from hive.mcp_server import web_server
from hive.mcp_tools import Tools

CHAT, CODE, TRIAGE = "c4" * 16, "0d" * 32, "7e" * 16  # made up
TOKENS = f"chat:{CHAT},code:{CODE},docs:{TRIAGE}"
OLD_VERSION, NEW_VERSION = "2025-11-25", "2026-07-28"


class Lines(list[str]):
    def questions(self) -> list[str]:
        return [x for x in self if " tool=" in x]


@contextmanager
def opened(memory: Any) -> Iterator[Any]:
    yield memory


def tools(open_memory: Callable[[], Any], lines: Lines, **changed: Any) -> Tools:
    questions = QuestionLog([CHAT, CODE, TRIAGE], lines.append)
    clock = {"now": lambda: NOW}
    return Tools(open_memory, SUPPLIERS, questions, **(clock | changed))


def in_memory(server: Any, name: str, arguments: Any = None) -> CallToolResult:
    """One question through a real client, without a network."""

    async def ask() -> CallToolResult:
        async with Client(server) as client:
            return await client.call_tool(name, arguments or {})

    return anyio.run(ask)


def text_of(result: CallToolResult) -> str:
    (block,) = result.content
    assert block.type == "text" and result.structured_content is None
    return block.text


@contextmanager
def running(made: Tools, hosts: str = "") -> Iterator[str]:
    """The real app on a free local port. Gives its address."""
    access = Access.from_settings(TOKENS, hosts)
    server = web_server(app(made.server(), access, made.questions), "127.0.0.1", 0)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    until = time.monotonic() + 10
    while not server.started and time.monotonic() < until:
        time.sleep(0.01)
    assert server.started
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(10)
        assert not thread.is_alive()


def over_http(
    address: str,
    calls: list[tuple[str, dict[str, Any]]],
    token: str = CHAT,
    mode: str = "auto",
) -> tuple[str, list[CallToolResult]]:
    """The protocol version, and the answers to these questions over one connection."""

    async def ask() -> tuple[str, list[CallToolResult]]:
        headers = {"Authorization": f"Bearer {token}"}
        async with (
            httpx2.AsyncClient(headers=headers, timeout=30) as http,
            Client(
                streamable_http_client(f"{address}/mcp", http_client=http), mode=mode
            ) as client,
        ):
            answers = [await client.call_tool(name, given) for name, given in calls]
            return client.protocol_version, answers

    return anyio.run(ask)
