"""Questions to the shared memory over MCP (PROJ-17). Read-only, no model. See docs/hive/mcp.md.

    python -m hive.mcp_server       # started with: ops/hive-mcp.sh up

Settings: HIVE_MCP_TOKENS, HIVE_MCP_HOSTS and the login of the reader (PGUSER, PGPASSWORD).
It refuses to start without a valid token, without the database, or as a role that could write."""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import uvicorn

from hive.db import PostgresMemory, connect_reader
from hive.log import log
from hive.mcp_http import Access, app
from hive.mcp_log import LibraryLog, QuestionLog
from hive.mcp_tools import NO_ANSWER, Tools
from hive.suppliers import Suppliers

HOST, PORT = "0.0.0.0", 8000  # inside the container; Compose publishes it on 127.0.0.1


@contextmanager
def open_memory() -> Iterator[PostgresMemory]:
    """A new connection as hive_reader, checked, in one read-only snapshot."""
    with connect_reader() as conn:
        yield PostgresMemory(conn)


def check_database() -> None:
    import psycopg

    try:
        with open_memory():
            pass
    except psycopg.Error as exc:
        raise SystemExit(
            f"refusing to start: {NO_ANSWER}: {type(exc).__name__}"
        ) from None


def web_server(web_app: Any, host: str, port: int) -> uvicorn.Server:
    """One process. No access log: the question log has what is needed."""
    return uvicorn.Server(
        uvicorn.Config(
            web_app,
            host=host,
            port=port,
            log_config=None,
            access_log=False,
            server_header=False,
            ws="none",
            timeout_graceful_shutdown=5,
        )
    )


def main() -> None:
    access = Access.from_settings(
        os.getenv("HIVE_MCP_TOKENS") or "", os.getenv("HIVE_MCP_HOSTS") or ""
    )
    questions = QuestionLog(access.tokens.values())
    logging.basicConfig(handlers=[LibraryLog(questions)], level=logging.WARNING)
    # the entry checks the host name first and writes its own line, at most one per minute
    logging.getLogger("mcp.server.transport_security").setLevel(logging.ERROR)
    tools = Tools(open_memory, Suppliers.from_env(), questions)
    check_database()
    log(f"MCP server started for {', '.join(access.tokens)}")
    web_server(app(tools.server(), access, questions), HOST, PORT).run()


if __name__ == "__main__":
    main()
