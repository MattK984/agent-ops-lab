"""Fetch one fixed address: https only, few redirects, a size limit and a time limit.

Every problem is a FetchError with a short `kind`, so the caller can record it and go on with the next
source. The body is never logged."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx

USER_AGENT = "news-digest/0.1"
MAX_BYTES = 6_000_000
MAX_REDIRECTS = 3
TIMEOUT_S = 30.0
REDIRECT_CODES = (301, 302, 303, 307, 308)


class FetchError(RuntimeError):
    def __init__(self, kind: str, status: int | None = None):
        super().__init__(kind)
        self.kind = kind
        self.status = status


@dataclass(frozen=True)
class Fetched:
    status: int
    body: bytes


class Fetcher:
    def __init__(
        self,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        # trust_env stays on (a proxy may be needed); redirects are followed by hand below
        self._client = httpx.Client(
            transport=transport,
            timeout=TIMEOUT_S,
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"},
        )
        self._clock = clock

    def close(self) -> None:
        self._client.close()

    def get(self, url: str) -> Fetched:
        deadline = self._clock() + TIMEOUT_S
        try:
            for _ in range(MAX_REDIRECTS + 1):
                if urlsplit(url).scheme != "https":
                    raise FetchError("not-https")
                with self._client.stream("GET", url) as r:
                    if r.status_code in REDIRECT_CODES:
                        url = urljoin(url, r.headers.get("location", ""))
                        continue
                    if r.status_code != 200:
                        raise FetchError("http-status", r.status_code)
                    return Fetched(r.status_code, self._read(r, deadline))
            raise FetchError("too-many-redirects")
        except httpx.TimeoutException:
            raise FetchError("timeout") from None
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            raise FetchError(type(exc).__name__) from None

    def _read(self, r: httpx.Response, deadline: float) -> bytes:
        """Read up to the limits; httpx's own timeout only covers a single read."""
        body = bytearray()
        for chunk in r.iter_bytes():
            body += chunk
            if len(body) > MAX_BYTES:
                raise FetchError("too-large", r.status_code)
            if self._clock() > deadline:
                raise FetchError("timeout", r.status_code)
        return bytes(body)
