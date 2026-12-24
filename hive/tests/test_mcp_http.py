"""Who may ask, over real HTTP on a local port, with the client of the SDK."""

import json
import logging
import socket
import time
from contextlib import contextmanager

import httpx2
import pytest
from helpers import run_ask
from mcp_helpers import (
    CHAT,
    CODE,
    NEW_VERSION,
    OLD_VERSION,
    TOKENS,
    Lines,
    opened,
    over_http,
    running,
    text_of,
    tools,
)
from sample_hive import sample_memory

from hive import mcp_server
from hive.mcp_http import Access
from hive.mcp_log import LibraryLog, QuestionLog
from hive.mcp_tools import RULES

CALL = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {"name": "about_asset", "arguments": {"asset_id": "ra-gw-01"}},
}


@pytest.fixture(scope="module")
def memory():
    return sample_memory()


@pytest.fixture(scope="module")
def lines():
    return Lines()


@pytest.fixture(scope="module")
def address(memory, lines):
    with running(tools(lambda: opened(memory), lines), "mcp.example") as url:
        yield url


@pytest.fixture(autouse=True)
def fresh(lines):
    lines.clear()


def post(address, body=CALL, **headers):
    """A plain request on the older protocol version, as `curl` would send it."""
    sent = {
        "Authorization": f"Bearer {CHAT}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": OLD_VERSION,
    } | {k.replace("_", "-"): v for k, v in headers.items()}
    content = body if isinstance(body, bytes) else json.dumps(body).encode()
    return httpx2.post(
        f"{address}/mcp",
        content=content,
        headers={k: v for k, v in sent.items() if v is not None},
        timeout=10,
    )


# ---------------------------------------------------------------- allowed


@pytest.mark.parametrize(
    ("mode", "version"), [("auto", NEW_VERSION), ("legacy", OLD_VERSION)]
)
def test_current_and_older_clients_get_the_same_answer(memory, address, mode, version):
    call = ("about_asset", {"asset_id": "ra-gw-01"})
    spoken, (result,) = over_http(address, [call], mode=mode)
    assert spoken == version
    assert text_of(result) == f"{RULES}\n{run_ask(memory, 'asset ra-gw-01')[1]}"


def test_two_clients_have_different_names_in_the_log(address, lines):
    for token in (CHAT, CODE):
        over_http(address, [("memory_overview", {})], token=token)
    assert [x.split(" ")[1] for x in lines.questions()] == [
        "client=chat",
        "client=code",
    ]
    assert CHAT not in "\n".join(lines) and CODE not in "\n".join(lines)


@pytest.mark.parametrize(
    "host",
    ["127.0.0.1", "localhost", "localhost:4020", "hive-mcp:8000", "mcp.example:443"],
)
def test_allowed_hosts_with_any_port(address, host):
    found = post(address, Host=host)
    assert found.status_code == 200
    assert found.json()["result"]["content"][0]["text"].startswith(RULES)


def test_health_needs_no_token_and_no_database(lines):
    def ask():
        raise AssertionError("the database was asked")

    with running(tools(ask, lines)) as url:
        found = httpx2.get(f"{url}/healthz")
        assert (found.status_code, found.text) == (200, "ok")
        assert httpx2.get(f"{url}/healthz", headers={"Host": "evil"}).text == ""


# ---------------------------------------------------------------- refused


@pytest.mark.parametrize(
    "sent",
    [
        None,
        "",
        "Bearer",
        f"Bearer {'0' * 32}",
        f"Bearer {CHAT[:-1]}",
        f"Bearer {CHAT}0",
        f"Basic {CHAT}",
        CHAT,
        "Bearer chat",
        "Bearer \xff",
    ],
)
def test_no_valid_token(address, lines, sent):
    found = post(address, Authorization=sent and sent.encode("latin-1"))
    assert (found.status_code, found.content) == (401, b"")
    assert "resource_metadata" not in found.headers["www-authenticate"]
    assert not lines.questions()


def test_two_tokens_in_one_request(address):
    headers = [("Authorization", f"Bearer {CHAT}")] * 2
    assert httpx2.post(f"{address}/mcp", headers=headers).status_code == 401


@pytest.mark.parametrize(
    "path", ["/", "/mcp/", "/docs", "/.well-known/oauth-protected-resource"]
)
def test_no_path_answers_without_a_token(address, path):
    found = httpx2.get(address + path)
    assert (found.status_code, found.content) == (401, b"")


@pytest.mark.parametrize("host", ["x/healthz?", "x/healthz#", "127.0.0.1/healthz?"])
def test_the_host_header_cannot_pretend_to_be_the_health_check(address, host):
    """Some libraries build the address of a request from the Host header."""
    target = address.removeprefix("http://").split(":")
    body = json.dumps(CALL)
    with socket.create_connection((target[0], int(target[1])), timeout=5) as conn:
        conn.sendall(
            f"POST /mcp HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n"
            f"Accept: application/json\r\nContent-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n{body}".encode()
        )
        answer = conn.makefile("rb").read()
    assert answer.split()[1] in (b"400", b"401") and b"ra-gw-01" not in answer


def test_a_wrong_token_with_the_client_of_the_sdk(address, lines):
    with pytest.raises(Exception):  # noqa: B017  (its type belongs to the SDK)
        over_http(address, [("memory_overview", {})], token="0" * 32)
    assert not lines.questions()


@pytest.mark.parametrize(
    "host", ["evil.example", "127.0.0.1.evil.example", "evil.example:8000", "0.0.0.0"]
)
def test_wrong_host(address, lines, host):
    found = post(address, Host=host)
    assert (found.status_code, found.content) == (421, b"")
    assert not lines.questions()


@pytest.mark.parametrize(
    "origin", ["https://evil.example", "http://127.0.0.1", "null", ""]
)
def test_every_origin_is_refused(address, lines, origin):
    found = post(address, Origin=origin)
    assert (found.status_code, found.content) == (403, b"")
    assert not lines.questions()


@pytest.mark.parametrize("version", [OLD_VERSION, NEW_VERSION])
def test_a_body_of_more_than_64_kb(address, lines, version):
    body = json.dumps(CALL).encode()
    allowed = body + b" " * (64 * 1024 - len(body))
    assert post(address, allowed).status_code == 200
    lines.clear()
    found = post(address, allowed + b" ", MCP_Protocol_Version=version)
    assert found.status_code == 413 and "ra-gw-01" not in found.text
    assert not lines.questions()


def test_a_large_body_without_a_token_is_not_read(address):
    assert post(address, b"x" * 70_000, Authorization=None).status_code == 401


# ---------------------------------------------------------------- the client goes away


@pytest.mark.parametrize("version", [OLD_VERSION, NEW_VERSION])
def test_a_client_that_leaves_does_not_keep_a_connection(memory, version):
    events = []
    lines = Lines()

    @contextmanager
    def slow():
        events.append("open")
        try:
            time.sleep(0.5)
            yield memory
        finally:
            events.append("closed")

    body = CALL | {
        "params": CALL["params"]
        | {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": version,
                "io.modelcontextprotocol/clientCapabilities": {},
            }
        }
    }
    with running(tools(slow, lines)) as url:
        with pytest.raises(httpx2.ReadTimeout):
            httpx2.post(
                f"{url}/mcp",
                json=body,
                headers={
                    "Authorization": f"Bearer {CHAT}",
                    "Accept": "application/json, text/event-stream",
                    "MCP-Protocol-Version": version,
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": "about_asset",
                },
                timeout=0.2,
            )
        until = time.monotonic() + 5
        while len(events) < 2 and time.monotonic() < until:
            time.sleep(0.01)
        assert events == ["open", "closed"]
        assert post(url).status_code == 200
    assert len(lines.questions()) == 2


# ---------------------------------------------------------------- settings


@pytest.mark.parametrize(
    ("setting", "message"),
    [
        ("", "not set; use name:token with a token from: openssl rand -hex 32"),
        (f"chat:{CHAT},", "entry 2 has no valid name; use name:token, "),
        (CHAT, "entry 1 has no valid name; use name:token, "),
        (f"Chat:{CHAT}", "entry 1 has no valid name; use name:token, "),
        (f"a_b:{CHAT}", "entry 1 has no valid name; use name:token, "),
        ("chat:", "the token of entry 1 (chat) is not valid; "),
        (f"chat:{CHAT[:31]}", "the token of entry 1 (chat) is not valid; "),
        (f"chat:{CHAT[:-1]}g", "the token of entry 1 (chat) is not valid; "),
        (f"chat:{CHAT},code:short", "the token of entry 2 (code) is not valid; "),
        (f"{CHAT}:chat", "the token of entry 1 is not valid; "),
        (f"chat:{CHAT},chat:{CODE}", "the name of entry 2 (chat) is used twice"),
        (
            f"chat:{CHAT},code:{CHAT.upper()}",
            "the token of entry 2 (code) is used twice",
        ),
    ],
)
def test_it_refuses_to_start_without_valid_tokens(monkeypatch, setting, message):
    monkeypatch.setenv("HIVE_MCP_TOKENS", setting)
    with pytest.raises(SystemExit) as stopped:
        mcp_server.main()
    said = str(stopped.value)
    assert said.startswith(f"refusing to start: HIVE_MCP_TOKENS: {message}")
    assert CHAT[:16] not in said.lower() and CODE[:16] not in said


def test_the_names_of_hosts_are_checked():
    access = Access.from_settings(TOKENS, " mcp.example , box-1,")
    assert access.hosts == (
        *("127.0.0.1", "localhost", "hive-mcp"),
        *("mcp.example", "box-1"),
    )
    for wrong in ("https://mcp.example", "mcp.example:443", "*", "*.example"):
        with pytest.raises(SystemExit, match="HIVE_MCP_HOSTS: .* is not a host name"):
            Access.from_settings(TOKENS, wrong)


def test_it_refuses_to_start_without_a_database_login(monkeypatch):
    monkeypatch.setenv("HIVE_MCP_TOKENS", TOKENS)
    monkeypatch.setenv(
        "HIVE_SUPPLIERS", str(mcp_server.__file__).split("src")[0] + "suppliers.yaml"
    )
    monkeypatch.delenv("PGPASSWORD", raising=False)
    with pytest.raises(SystemExit, match="Set HIVE_READER_USER and HIVE_READER_PASS"):
        mcp_server.main()


# ---------------------------------------------------------------- the log


def test_refused_logins_are_one_line_per_minute():
    lines, now = Lines(), [100.0]
    log = QuestionLog([CHAT], lines.append, lambda: now[0])
    for seconds in (0, 1, 58.9, 0.2, 1):
        now[0] += seconds
        log.refused("no valid token")
    assert [x.split(" ", 1)[1] for x in lines] == [
        "request refused: no valid token",
        "request refused: no valid token (2 more since the last line)",
    ]


def test_a_refused_login_is_logged_without_what_was_sent(memory):
    lines = Lines()
    with running(tools(lambda: opened(memory), lines)) as url:
        for _ in range(3):
            post(url, Authorization="Bearer s3cret-value")
    (line,) = lines
    assert line.endswith(" request refused: no valid token")


def test_warnings_of_the_libraries_are_one_line_without_a_token(capsys):
    handler = LibraryLog(QuestionLog([CHAT]))
    try:
        raise ValueError("rows of the answer")
    except ValueError as exc:
        handler.emit(
            logging.LogRecord(
                "mcp.x",
                logging.ERROR,
                "f",
                1,
                "failed\nfor %s",
                (CHAT,),
                (ValueError, exc, exc.__traceback__),
            )
        )
    assert capsys.readouterr().err == "hive: mcp.x: failed for (token) (ValueError)\n"
