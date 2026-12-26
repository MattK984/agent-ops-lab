"""What stands in front of the page. Any website open in the same browser can send requests to a local
address, so being reachable only from this computer is not enough.

Every request passes `Gate`, in this order: host, origin, session. The one-time token and the decision
function come after it (app.py)."""

from __future__ import annotations

import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field

from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import cookie_parser
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

COOKIE = "intake_session"
CODE_PATH = "/code"
MAX_WRONG_CODES = 10
MAX_TOKENS = 200  # per session; the oldest go first


@dataclass
class Session:
    tokens: dict[str, int] = field(default_factory=dict)  # token -> proposal id

    def new_token(self, proposal_id: int) -> str:
        while len(self.tokens) >= MAX_TOKENS:
            del self.tokens[next(iter(self.tokens))]
        token = secrets.token_urlsafe(24)
        self.tokens[token] = proposal_id
        return token

    def use_token(self, token: str, proposal_id: int) -> bool:
        """True once, and only for the proposal it was made for."""
        return self.tokens.pop(token, None) == proposal_id


class Access:
    """Access code and sessions. Both live in memory only, so a restart makes them invalid."""

    def __init__(self, code: str):
        self._code = code.encode()
        self._sessions: dict[str, Session] = {}
        self._wrong = 0

    @property
    def locked(self) -> bool:
        return self._wrong >= MAX_WRONG_CODES

    def sign_in(self, code: str) -> str | None:
        """The key of a new session, or None. After 10 wrong codes the right one is refused too."""
        if self.locked:
            return None
        if not hmac.compare_digest(code.strip().encode(), self._code):
            self._wrong += 1
            return None
        key = secrets.token_urlsafe(32)
        self._sessions[key] = Session()
        return key

    def session(self, cookie_header: str | None) -> Session | None:
        # cookies don't know ports: other local programs may have set some here as well
        return self._sessions.get(cookie_parser(cookie_header or "").get(COOKIE, ""))


Refuse = Callable[[int, str, str], Response]  # status, title, text


class Gate:
    def __init__(
        self,
        app: ASGIApp,
        access: Access,
        hosts: tuple[str, ...],
        headers: dict[str, str],
        refuse: Refuse,
    ):
        self._app = app
        self._access = access
        self._hosts = hosts
        self._headers = headers
        self._refuse = refuse

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in self._headers.items():
                    headers[name] = value
            await send(message)

        refused = self._check(scope)
        await (refused or self._app)(scope, receive, send_with_headers)

    def _check(self, scope: Scope) -> Response | None:
        headers = Headers(scope=scope)
        host = headers.get("host", "").lower()
        if host not in self._hosts or len(headers.getlist("host")) != 1:
            return self._refuse(
                400, "Wrong address", f"This page answers only at {self._hosts[0]}."
            )
        origins = headers.getlist("origin")
        if scope["method"] not in ("GET", "HEAD") and any(
            o != f"http://{host}" for o in origins
        ):
            return self._refuse(
                403, "Refused", "This request came from another website."
            )
        session = self._access.session(headers.get("cookie"))
        if session is None and scope["path"] != CODE_PATH:
            return self._refuse(
                401,
                "Not signed in",
                "Open the link that ./intake.sh demo or ./intake.sh review has printed.",
            )
        scope["session"] = session
        return None
