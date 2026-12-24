"""Who may ask (PROJ-17): one token per client, no browser page, only known host names. Checked before MCP reads
anything of the request."""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from mcp.server import Server
from mcp.server.transport_security import (
    TransportSecurityMiddleware,
    TransportSecuritySettings,
)
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

from hive.mcp_log import QuestionLog
from hive.mcp_tools import CLIENT

PATH = "/mcp"
HEALTH = "/healthz"
MAX_BODY = 64 * 1024
OWN_HOSTS = ("127.0.0.1", "localhost", "hive-mcp")  # the last one: the Compose service
_NAME = re.compile(r"[a-z0-9-]+")
_TOKEN = re.compile(r"[0-9a-fA-F]{32,}")
_HOST = re.compile(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", re.IGNORECASE)


@dataclass(frozen=True)
class Access:
    tokens: Mapping[str, str]  # name of the client -> token
    hosts: tuple[str, ...] = OWN_HOSTS

    @classmethod
    def from_settings(cls, tokens: str, hosts: str) -> Access:
        return cls(_read_tokens(tokens), OWN_HOSTS + _read_hosts(hosts))

    def client(self, request: Request) -> str | None:
        """Every token is compared, so the time does not depend on which one matches."""
        given = request.headers.getlist("authorization")
        scheme, _, sent = given[0].partition(" ") if len(given) == 1 else ("", "", "")
        if scheme.lower() != "bearer":
            return None
        found = None
        for name, token in self.tokens.items():
            if hmac.compare_digest(_digest(sent.strip()), _digest(token)):
                found = name
        return found

    @property
    def transport(self) -> TransportSecuritySettings:
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[h for name in self.hosts for h in (name, f"{name}:*")],
            allowed_origins=[],
        )


def _digest(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()


def _refuse(setting: str, why: str) -> SystemExit:
    return SystemExit(f"refusing to start: {setting}: {why}")


def _read_tokens(setting: str) -> dict[str, str]:
    """`name:token,name:token`. A message names the entry, never what could be a token."""
    if not setting.strip():
        raise _refuse(
            "HIVE_MCP_TOKENS",
            "not set; use name:token with a token from: openssl rand -hex 32",
        )
    out: dict[str, str] = {}
    for number, entry in enumerate(setting.split(","), 1):
        name, colon, token = (part.strip() for part in entry.partition(":"))
        if not colon or not _NAME.fullmatch(name):
            raise _refuse(
                "HIVE_MCP_TOKENS",
                f"entry {number} has no valid name; use name:token, names with a-z, 0-9 and -",
            )
        # name and token could be the wrong way round
        shown = f"entry {number}" + ("" if _TOKEN.search(name) else f" ({name})")
        if not _TOKEN.fullmatch(token):
            raise _refuse(
                "HIVE_MCP_TOKENS",
                f"the token of {shown} is not valid; use at least 32 hex characters",
            )
        if name in out:
            raise _refuse("HIVE_MCP_TOKENS", f"the name of {shown} is used twice")
        if token.lower() in (t.lower() for t in out.values()):
            raise _refuse("HIVE_MCP_TOKENS", f"the token of {shown} is used twice")
        out[name] = token
    return out


def _read_hosts(setting: str) -> tuple[str, ...]:
    names = tuple(h.strip() for h in setting.split(",") if h.strip())
    for name in names:
        if not _HOST.fullmatch(name):
            raise _refuse(
                "HIVE_MCP_HOSTS",
                f"{name!r} is not a host name; use names without http:// and without a port",
            )
    return names


@dataclass(frozen=True)
class Gate:
    """In front of everything. The answer to a refused request is empty."""

    app: ASGIApp
    access: Access
    log: QuestionLog

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
        elif scope["type"] == "http":
            # scope["path"], never request.url: that one is built from the Host header
            health = scope["path"] == HEALTH
            answer = await self._refusal(Request(scope), needs_token=not health)
            if answer is None and health:
                answer = PlainTextResponse("ok")
            await (answer or self.app)(scope, receive, send)

    async def _refusal(self, request: Request, needs_token: bool) -> Response | None:
        if needs_token:
            client = self.access.client(request)
            if client is None:
                self.log.refused("no valid token")
                return Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
            request.scope[CLIENT] = client
        if "origin" in request.headers:
            self.log.refused("Origin header")
            return Response(status_code=403)
        check = TransportSecurityMiddleware(self.access.transport)
        if await check.validate_request(request):
            self.log.refused("host name")
            return Response(status_code=421)
        return None


def app(server: Server[Any], access: Access, log: QuestionLog) -> ASGIApp:
    mcp = server.streamable_http_app(
        streamable_http_path=PATH,
        json_response=True,
        json_cancel_on_disconnect=True,
        stateless_http=True,
        max_request_body_size=MAX_BODY,
        transport_security=access.transport,
    )
    return Gate(mcp, access, log)
