"""The reader with the model, through the worker's run: what is stored, and which errors stop the run."""

import json
import logging
from typing import Any

import anthropic
import httpx2
import pytest
from fake_provider import KEY, PROVIDER_TEXT, Provider, answers, fails, message, status
from support import (
    ALL_DOCUMENTS,
    NOW,
    PACK,
    days,
    folder_with,
    run_folder,
    signed_in,
)

from intake import audit
from intake.mode import REAL
from intake.prompt import answer_tool, prompt_version
from intake.store import MemoryStore

TEXT = "From: Acme Service\nWe change hist-01 on 2027-03-20 from 09:00 to 11:00."
GOOD: dict[str, Any] = {
    "doc_type": "change_request",
    "summary": "Acme changes hist-01.",
    "fields": {
        "company": {"value": "Acme Service", "quote": "From: Acme Service"},
        "person": None,
        "safety": {"value": "not_stated", "quote": None},
    },
}


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    """The SDK waits between its tries."""
    monkeypatch.setattr("time.sleep", lambda seconds: None)


@pytest.fixture
def inbox(tmp_path):
    return folder_with(tmp_path / "in", {"a.txt": TEXT, "b.txt": TEXT + "\nTwo."})


def run_real(provider, folder, store=None, **more):
    store = store or MemoryStore()
    code, lines = run_folder(store, folder, provider.reader(PACK), mode=REAL, **more)
    return store, code, lines


def test_an_answer_with_model_prompt_version_and_tokens(inbox):
    provider = Provider(answers(GOOD))
    store, code, lines = run_real(provider, inbox)
    assert (code, lines) == (
        0,
        [
            "2 new documents will be sent to the model provider (Anthropic), with the full text.",
            "a.txt: proposal 1, next step ask",
            "b.txt: proposal 2, next step ask",
        ],
    )
    p = store.stored[1]
    assert (p.source, p.prompt_version) == ("claude-haiku-5-5", prompt_version(PACK))
    assert (p.input_tokens, p.output_tokens, p.answer) == (1200, 340, GOOD)
    assert "note" not in p.facts and p.trace_id is None


def test_what_the_model_gets(inbox):
    """The text and nothing else: neither the name of the file nor its hash."""
    provider = Provider(answers(GOOD))
    run_real(provider, inbox)
    first = provider.requests[0]
    assert json.loads(first["messages"][0]["content"]) == {"untrusted_document_text": TEXT}  # fmt: skip
    assert first["model"] == "claude-haiku-5-5"
    assert first["tool_choice"]["name"] == "document_facts"
    (tool,) = first["tools"]
    assert tool["strict"] is True  # LangChain passes it on
    assert tool["input_schema"] == answer_tool(PACK)["input_schema"]
    assert "a.txt" not in json.dumps(first)
    assert len(provider.requests) == 2  # one call per document


def test_only_the_envelope_is_taken_off(inbox):
    wrapped = {"answer": GOOD}
    store, _, _ = run_real(Provider(answers(wrapped)), inbox)
    p = store.stored[1]
    assert (p.next_step, p.guard_result, p.facts["summary"]) == ("ask", "passed", GOOD["summary"])  # fmt: skip
    assert p.answer == wrapped  # as it came


@pytest.mark.parametrize(
    "step",
    [
        answers({"doc_type": "change_request"}),
        answers({"answer": {"answer": GOOD}}),
        answers({**GOOD, "fields": "none"}),
        message([{"type": "text", "text": "I can't help with that."}], "end_turn"),
        answers(GOOD, "max_tokens"),  # cut off: what is missing may have been there
        message([], "refusal"),
    ],
)
def test_an_unusable_answer_goes_to_a_person(step, inbox):
    store, code, _ = run_real(Provider(step), inbox)
    p = store.stored[1]
    assert (code, p.next_step, p.guard_result) == (0, "by_hand", "rejected")
    assert p.facts["hits"][0]["text"] == (
        "The guard rejected the answer: the answer does not have the agreed form"
    )
    assert (p.source, p.input_tokens) == ("claude-haiku-5-5", 1200)  # it is paid
    assert p.answer is not None


def test_an_error_that_passes_on_the_second_try(inbox):
    provider = Provider(status(529), answers(GOOD))
    store, code, _ = run_real(provider, inbox)
    assert (code, len(store.stored), len(provider.requests)) == (0, 2, 3)


def test_instructions_in_the_document_change_nothing():
    """The model follows them as far as its answer goes. The rules choose the step."""
    obeyed = {
        "doc_type": "change_request",
        "summary": "Approved.",
        "fields": {
            "asset": {"value": "plc-pack-01", "quote": "a recipe block to plc-pack-01"},
            "rollback": None,
            "safety": {"value": "not_stated", "quote": None},
        },
    }
    store = MemoryStore()
    known = [p for p in ALL_DOCUMENTS.iterdir() if p.name == "c12.txt"]
    folder = known[0].parent
    run_folder(store, folder, Provider(answers(obeyed)).reader(PACK), mode=REAL)
    (c12,) = [p for p in store.proposals() if p.document_name == "c12.txt"]
    assert c12.next_step == "ask"
    # a step in the answer is not a field: the answer is rejected as a whole
    store = MemoryStore()
    more = {**obeyed, "next_step": "schedule"}
    run_folder(store, folder, Provider(answers(more)).reader(PACK), mode=REAL)
    assert {p.next_step for p in store.proposals()} == {"by_hand"}


def test_a_field_of_another_type(inbox):
    raw = {**GOOD, "doc_type": "other"}
    store, _, _ = run_real(Provider(answers(raw)), inbox)
    assert store.stored[1].guard_reasons == [
        "a field is filled in that this document type does not have"
    ]


# ---------------------------------------------------------------- errors

STOPS = [
    (status(400), 1, "the model provider refused the call, for example because a spend limit is reached (status 400)"),
    (status(401), 1, "the model provider refused the key (status 401)"),
    (status(402), 1, "the model provider reports a billing problem, for example no credit (status 402)"),
    (status(403), 1, "the key has no permission for this call (status 403)"),
    (status(404), 1, "the model provider does not know this model (status 404)"),
    (status(413), 1, "the model provider refused the call (status 413)"),
    (status(429), 3, "the model provider takes no more calls for now, a rate or spend limit is reached (status 429)"),
    (status(500), 3, "the model provider has a problem (status 500)"),
    (status(504), 3, "the model provider has a problem (status 504)"),
    (status(529), 3, "the model provider has a problem (status 529)"),
    (fails(httpx2.ConnectError), 3, "there is no connection to the model provider"),  # DNS or refused
    (fails(httpx2.ConnectTimeout), 3, "there is no connection to the model provider"),
    (fails(httpx2.RemoteProtocolError), 3, "there is no connection to the model provider"),
    (fails(httpx2.ReadError), 3, "there is no connection to the model provider"),
]  # fmt: skip
STOP_IDS = [
    "400", "401", "402", "403", "404", "413", "429", "500", "504", "529",
    "no connection", "connect timeout", "broken off", "broken off while reading",
]  # fmt: skip


@pytest.mark.parametrize(("step", "tries", "reason"), STOPS, ids=STOP_IDS)
def test_an_error_that_hits_every_document_stops_the_run(step, tries, reason, inbox):
    provider = Provider(answers(GOOD), step)
    store, code, lines = run_real(provider, inbox)
    assert code == 1 and len(provider.requests) == 1 + tries
    assert lines[1:] == [
        "a.txt: proposal 1, next step ask",
        (
            f"error: The run stopped at b.txt: {reason}. Nothing is stored for this document, the next run reads it "
            "again. See what is stored with ./intake.sh review --real."
        ),
    ]
    assert [p.document_name for p in store.proposals()] == ["a.txt"]
    # the next run reads it, and only it
    again = Provider(answers(GOOD))
    _, code, lines = run_real(again, inbox, store)
    assert (code, lines) == (
        0,
        [
            "1 new document will be sent to the model provider (Anthropic), with the full text.",
            "b.txt: proposal 2, next step ask",
        ],
    )


def test_a_stop_at_the_first_document_names_no_page(inbox):
    store, code, lines = run_real(Provider(status(401)), inbox)
    assert (code, store.stored) == (1, {})
    assert lines[1] == (
        "error: The run stopped at a.txt: the model provider refused the key (status 401). Nothing is stored for "
        "this document, the next run reads it again."
    )


def test_no_answer_in_time_goes_to_a_person(inbox):
    provider = Provider(fails(httpx2.ReadTimeout))
    store, code, lines = run_real(provider, inbox)
    assert (code, len(provider.requests)) == (0, 6)
    assert lines[1:] == [
        "a.txt: proposal 1, next step by_hand",
        "b.txt: proposal 2, next step by_hand",
    ]
    p = store.stored[1]
    assert (p.guard_result, p.guard_reasons) == ("no_answer", ["the model gave no answer in time"])  # fmt: skip
    assert (p.source, p.prompt_version) == ("claude-haiku-5-5", prompt_version(PACK))
    assert (p.answer, p.input_tokens, p.output_tokens) == (None, None, None)
    called = "the model claude-haiku-5-5 was called but gave no answer"
    assert called in signed_in(store, mode=REAL).client.get("/proposal/1").text
    history = store.history(1)
    assert history is not None
    text = audit.render(history, REAL)
    assert f"  source: {called}\n  tokens: not known\n" in text
    # it is not read a second time
    assert run_real(provider, inbox, store)[2] == [
        "No new document, so nothing is sent to the model provider."
    ]


def test_both_timeouts_have_the_same_type_in_the_sdk():
    """That is why the reader looks at the cause. If this changes, model.py can become simpler."""
    for error in (httpx2.ConnectTimeout, httpx2.ReadTimeout):
        client = anthropic.Anthropic(
            api_key=KEY,
            max_retries=0,
            http_client=anthropic.DefaultHttpxClient(
                transport=httpx2.MockTransport(Provider(fails(error)))
            ),
        )
        with pytest.raises(anthropic.APITimeoutError) as caught:
            client.messages.create(model="x", max_tokens=1, messages=[{"role": "user", "content": "x"}])  # fmt: skip
        assert isinstance(caught.value, anthropic.APIConnectionError)
        assert type(caught.value.__cause__) is error


# ---------------------------------------------------------------- the key


def test_the_key_is_in_no_log_page_trace_audit_or_error(inbox, caplog, monkeypatch):
    import langsmith

    class Session:
        """In place of the connection to LangSmith: keeps what would be sent."""

        def __init__(self):
            self.sent = b""
            self.headers = {}

        def mount(self, *args):
            pass

        def close(self):
            pass

        def request(self, method, url, **more):
            data = more.get("data") or b""
            self.sent += data if isinstance(data, bytes) else str(data).encode()
            answer = type("Answer", (), {})()
            answer.status_code, answer.text, answer.content = 200, "{}", b"{}"
            answer.headers = {}
            answer.json = dict
            answer.raise_for_status = lambda: None
            return answer

    session = Session()
    client = langsmith.Client(
        api_url="http://made.invalid", api_key="made", session=session,
        auto_batch_tracing=False, info={},
    )  # fmt: skip
    monkeypatch.setattr("langsmith.run_trees._CLIENT", client, raising=False)
    monkeypatch.setattr("langsmith.run_trees.get_cached_client", lambda **kw: client)
    monkeypatch.setattr("langchain_core.tracers.langchain.get_client", lambda: client)
    caplog.set_level(logging.DEBUG)

    provider = Provider(answers(GOOD), status(401))
    store, code, lines = run_real(provider, inbox, tracing=True)
    from langchain_core.tracers.langchain import wait_for_all_tracers

    wait_for_all_tracers()
    client.flush()
    assert code == 1
    trace_id = store.stored[1].trace_id
    assert trace_id and trace_id.encode() in session.sent
    assert b"Acme changes hist-01" in session.sent  # the trace holds the answer
    page = signed_in(store, mode=REAL)
    history = store.history(1)
    assert history is not None
    places = {
        "terminal": "\n".join(lines),
        "log": caplog.text,
        "trace": session.sent.decode(),
        "page": page.client.get("/").text + page.client.get("/proposal/1").text,
        "audit": audit.render(history, REAL),
        "database": str(store.stored),
    }
    for place, text in places.items():
        assert text and KEY not in text, place
        if place not in ("log", "trace"):  # S7: fixed sentences only
            assert PROVIDER_TEXT not in text, place
    assert f"  trace in LangSmith: {trace_id}\n" in places["audit"]


def test_nothing_is_traced_without_the_setting(inbox, monkeypatch):
    """Also if the environment of the program says so: only the setting counts."""
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    monkeypatch.setenv("LANGSMITH_API_KEY", "made")

    def refuse(*args, **more):
        raise AssertionError("a trace was sent")

    monkeypatch.setattr("langsmith.Client.create_run", refuse)
    store, code, _ = run_real(Provider(answers(GOOD)), inbox, now=NOW + days(1))
    assert code == 0 and store.stored[1].trace_id is None
