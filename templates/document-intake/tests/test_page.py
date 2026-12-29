"""The review page as an HTTP app, and the decision function behind it."""

import base64
import hashlib
import re
from dataclasses import replace

import psycopg
import pytest
from sample_pages import write
from starlette.testclient import TestClient
from support import (
    ADDRESS,
    CLOCK,
    CODE,
    DOCUMENTS,
    NOW,
    PACK,
    FixedReader,
    Page,
    days,
    demo_page,
    folder_with,
    run_folder,
    signed_in,
    stored_answers,
)

from intake import audit
from intake.decide import decide
from intake.mode import DEMO
from intake.store import MemoryStore
from intake.web.app import create_app, write_code


def nothing_released(page):
    assert page.store.releases == {}
    for number in page.store.stored:
        assert page.client.get(f"/proposal/{number}/draft").status_code != 200


# ---------------------------------------------------------------- in front of the page


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/"), ("GET", "/proposal/1"), ("GET", "/proposal/1/draft"), ("GET", "/nothing"),
        ("GET", "/code/"), ("POST", "/proposal/1/decision"), ("POST", "/"), ("OPTIONS", "/"),
    ],
)  # fmt: skip
def test_without_a_session(method, path):
    page = demo_page()
    answer = page.browser().request(method, path)
    assert answer.status_code == 401
    for part in ("c01", "Auental", "scada"):
        assert part not in answer.text
    nothing_released(page)


def test_a_made_up_cookie_is_no_session():
    page = demo_page()
    answer = page.browser().get("/", headers={"cookie": "intake_session=x"})
    assert answer.status_code == 401


@pytest.mark.parametrize(
    "host", ["evil.example", "127.0.0.1", "127.0.0.1:4031", "localhost", "127.0.0.1:4030.evil.example", ""]
)  # fmt: skip
def test_wrong_host(host):
    page = demo_page()
    for path in ("/", "/code"):
        assert page.client.get(path, headers={"host": host}).status_code == 400
    answer = page.decide(1, "approve", headers={"host": host})
    assert answer.status_code == 400
    nothing_released(page)


def test_localhost_is_fine():
    page = Page(MemoryStore())
    host = {"host": "localhost:4030"}
    assert page.client.get("/code", headers=host).status_code == 200
    assert page.sign_in(origin="http://localhost:4030", **host).status_code == 303
    # the other name is another origin
    assert page.sign_in(origin="http://127.0.0.1:4030", **host).status_code == 403


@pytest.mark.parametrize(
    "origin", ["http://evil.example", "null", "https://127.0.0.1:4030", "http://127.0.0.1:4031", ""]
)  # fmt: skip
def test_foreign_origin(origin):
    page = demo_page()
    assert page.sign_in(origin=origin).status_code == 403
    answer = page.decide(1, "approve", headers={"origin": origin})
    assert answer.status_code == 403
    nothing_released(page)


def test_the_own_origin_or_none():
    page = demo_page()
    own = {"origin": "http://127.0.0.1:4030"}
    assert page.sign_in(**own).status_code == 303
    assert page.decide(1, "approve", headers=own).status_code == 303
    assert page.decide(2, "approve").status_code == 303


def test_headers_on_every_answer():
    page = demo_page()
    answers = [
        page.client.get("/"),
        page.client.get("/code"),
        page.client.get("/nothing"),
        page.browser().get("/"),
        page.client.get("/", headers={"host": "x"}),
        page.sign_in(),
    ]
    style = re.search(r"<style>(.*?)</style>", answers[0].text, re.DOTALL)
    assert style
    digest = base64.b64encode(hashlib.sha256(style[1].encode()).digest()).decode()
    for answer in answers:
        assert answer.headers["content-security-policy"] == (
            f"default-src 'none'; style-src 'sha256-{digest}'; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'"
        )
        assert answer.headers["x-content-type-options"] == "nosniff"
        # C1: with no-referrer a browser would send "Origin: null" with every form
        assert answer.headers["referrer-policy"] == "same-origin"
        assert answer.headers["cache-control"] == "no-store"


def test_pages_load_nothing_and_run_nothing():
    page = demo_page()
    for path in ("/", "/proposal/1", "/code"):
        text = page.client.get(path).text
        assert not re.search(r"<script|<img|<link|\son\w+=|style=|https?://", text)


def test_long_words_wrap_everywhere():
    """A URL as a reason or a long file name must not widen the page on a phone."""
    text = demo_page().client.get("/").text
    body = re.search(r"^body \{(.*?)\}", text, re.DOTALL | re.MULTILINE)
    assert body and "overflow-wrap: anywhere" in body[1]
    assert text.count("overflow-wrap") == 1  # nothing below takes it back


# ---------------------------------------------------------------- access code


def test_opening_the_link_changes_nothing():
    page = demo_page()
    visitor = page.browser()
    for method in ("GET", "HEAD"):
        answer = visitor.request(method, f"/code?code={CODE}")
        assert answer.status_code == 200 and "set-cookie" not in answer.headers
    assert f'value="{CODE}"' in visitor.get(f"/code?code={CODE}").text
    assert visitor.get("/").status_code == 401


def test_sign_in_makes_a_strict_cookie():
    answer = Page(MemoryStore()).sign_in()
    assert (answer.status_code, answer.headers["location"]) == (303, "/")
    cookie = answer.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert CODE not in cookie


def test_wrong_codes():
    page = demo_page()
    other = page.browser()
    for _ in range(10):
        answer = other.post("/code", data={"code": "wrong"})
        assert answer.status_code == 401 and "This code is wrong" in answer.text
    # the 11th is refused, also the right one
    for code in ("wrong", CODE):
        answer = other.post("/code", data={"code": code})
        assert answer.status_code == 429 and "set-cookie" not in answer.headers
    assert other.get("/").status_code == 401
    # an open session goes on
    assert page.client.get("/").status_code == 200


def test_after_a_restart_neither_the_old_code_nor_the_old_session_works():
    page = demo_page()
    restarted = create_app(
        page.store, PACK, mode=DEMO, clock=CLOCK, code="new-code", reviewer="Kim"
    )
    browser = TestClient(restarted, base_url=ADDRESS, follow_redirects=False)
    browser.cookies = page.client.cookies
    assert browser.get("/").status_code == 401
    assert browser.post("/code", data={"code": CODE}).status_code == 401
    assert browser.post("/code", data={"code": "new-code"}).status_code == 303


def test_the_code_file_is_private(tmp_path):
    path = tmp_path / "code"
    path.write_text("old")
    write_code(path, "new")
    assert path.read_text() == "new\n" and path.stat().st_mode & 0o777 == 0o600


# ---------------------------------------------------------------- what the page shows


def test_the_list_has_open_proposals_first():
    page = demo_page()
    page.decide(1, "approve")
    text = page.client.get("/").text
    order = [text.index(p) for p in ("c05.txt", "c08.txt", "Decided (1)", "c01.txt", "Refused files (0)")]  # fmt: skip
    assert order == sorted(order)
    assert "Waiting for a decision (2)" in text
    assert "The demo clock stands at Monday, March 1, 2027, 08:00." in text
    assert "all data is made up" in text


def test_one_proposal():
    text = demo_page().client.get("/proposal/1").text
    for part in (
        "all data is made up",
        "answer written by hand, not by a model",
        "The request is complete and fits every window",
        '<dd class="quote">Technician: Paul Muster, Auental Automation</dd>',
        "Vendor&#39;s release: This is only a claim of the supplier. Check the release",
        "This takes about 40 minutes.",  # only in the original document
        "PART 2 OF 2: CONFIRMATION FOR THE SUPPLIER",
        "The decision is stored with your name: Kim Muster.",
    ):
        assert part in text


APART = "We change hist-01.\nOn the 20th of <March> or 20 March 2027.\nFrom 9:00\nto 1:30 pm."


def with_a_time(tmp_path, quote, **more):
    """One proposal whose start has these passages."""
    raw = {
        "doc_type": "change_request",
        "summary": "Fine.",
        "fields": {"start": {"value": "2027-03-20T09:00", "quote": quote, **more}},
    }
    store = MemoryStore()
    run_folder(store, folder_with(tmp_path / "in", {"a.txt": APART}), FixedReader(raw))
    return store


def shown(store):
    """The passages of the field on the page, and its line in the audit."""
    page = signed_in(store).client.get("/proposal/1").text
    history = store.history(1)
    assert history is not None
    (line,) = [x for x in audit.render(history, DEMO).splitlines() if x.startswith("  start: ")]  # fmt: skip
    return re.findall(r'<dd class="quote">(.*?)</dd>', page, re.DOTALL), line


def test_two_different_passages_are_both_shown_with_labels(tmp_path):
    date_quote = "On the 20th of <March> or 20 March 2027."
    store = with_a_time(tmp_path, "From 9:00\nto 1:30 pm.", date_quote=date_quote)
    assert shown(store) == (
        [
            '<span class="soft">date:</span> On the 20th of &lt;March&gt; or 20 March 2027.',
            '<span class="soft">time:</span> From 9:00\nto 1:30 pm.',
        ],
        f'  start: 2027-03-20T09:00 <- date: "{date_quote}", time: "From 9:00 to 1:30 pm."',
    )
    p = store.proposal(1)
    assert p.intact and p.facts["fields"]["start"]["date_quote"] == date_quote
    # the hash covers the passage with the date
    for changed in ({"date_quote": "20 March 2027"}, {}):
        start = {k: v for k, v in p.facts["fields"]["start"].items() if k != "date_quote"}  # fmt: skip
        fields = {"start": start | changed}
        assert not replace(p, facts={**p.facts, "fields": fields}).intact


def test_equal_passages_are_shown_once(tmp_path):
    """Equal like in the search for a quote: line breaks and spaces don't count."""
    quote = "20 March 2027.\nFrom 9:00"
    store = with_a_time(tmp_path, quote, date_quote="20 March 2027. From  9:00")
    assert shown(store) == ([quote], '  start: 2027-03-20T09:00 <- "20 March 2027. From 9:00"')  # fmt: skip


def test_a_proposal_from_before_the_second_passage():
    """Its facts have no such key. The hash is the one that the version before gave to c01."""
    page = demo_page()
    p = page.store.proposal(1)
    assert p.hash == "28924f7083657d07cdc8ad91f00031c2fec4f355db41b97382dc1334b9308e66"
    assert set(p.facts["fields"]["start"]) == {"value", "quote"}
    passages, line = shown(page.store)
    assert not any("soft" in x for x in passages) and "date:" not in line
    assert page.decide(1, "approve").status_code == 303
    assert page.client.get("/proposal/1/draft").status_code == 200


def test_refused_files_are_listed(tmp_path):
    store = MemoryStore()
    run_folder(store, folder_with(tmp_path / "in", {"<b>.pdf": "x"}))
    text = signed_in(store).client.get("/").text
    assert "<strong>&lt;b&gt;.pdf</strong>: not a .txt or .md file" in text


def test_document_text_is_shown_as_text(tmp_path):
    nasty = "<script>alert(1)</script>\n<b>bold</b>\u202eabc\x1b[31m {{ 7*7 }}\nhist-01"
    quote = {"value": "<i>x</i>", "quote": "<script>alert(1)</script>"}
    raw = {
        "doc_type": "change_request",
        "summary": "A <b>.",
        "fields": {"change": quote},
    }
    store = MemoryStore()
    run_folder(store, folder_with(tmp_path / "in", {"a.txt": nasty}), FixedReader(raw))
    page = signed_in(store)
    text = page.client.get("/proposal/1").text
    assert "<script" not in text and "<b>" not in text and "<i>" not in text
    assert "\u202e" not in text and "\x1b" not in text
    assert (
        "&lt;script&gt;alert(1)&lt;/script&gt;\n&lt;b&gt;bold&lt;/b&gt;[U+202E]abc[U+001B][31m {{ 7*7 }}"
        in text
    )
    assert "<script" not in page.client.get("/").text


def test_a_rejected_answer_is_not_shown(tmp_path):
    raw = {"doc_type": "other", "summary": "Call 555 now.", "fields": {}}
    store = MemoryStore()
    run_folder(store, folder_with(tmp_path / "in", {"a.txt": "x"}), FixedReader(raw))
    page = signed_in(store)
    for path in ("/", "/proposal/1"):
        text = page.client.get(path).text
        assert "Call 555" not in text
        assert "The guard rejected the answer: summary contains a number" in text


def test_the_sample_pages(tmp_path):
    write(tmp_path / "pages", DOCUMENTS, stored_answers())
    names = sorted(p.name for p in (tmp_path / "pages").iterdir())
    assert names == ["c01.html", "c05.html", "c08.html", "list.html"]
    assert "Ask the supplier" in (tmp_path / "pages" / "c05.html").read_text("utf-8")


# ---------------------------------------------------------------- decisions


def test_approve_and_download():
    page = demo_page()
    answer = page.decide(1, "approve")
    assert (answer.status_code, answer.headers["location"]) == (303, "/proposal/1")
    d = page.store.decisions[1]
    assert (d.verdict, d.decided_by, d.reason, d.decided_at) == ("approve", "Kim Muster", None, NOW)  # fmt: skip
    p = page.store.proposal(1)
    download = page.client.get("/proposal/1/draft")
    assert download.content == p.draft.encode()
    assert replace(p, draft=download.content.decode()).intact  # what was hashed
    assert download.headers["content-type"] == "text/plain; charset=utf-8"
    assert download.headers["content-disposition"] == 'attachment; filename="proposal-1.txt"'  # fmt: skip
    text = page.client.get("/proposal/1").text
    assert "Download the approved draft" in text and "<form" not in text


def test_reject_needs_a_reason():
    page = demo_page()
    for reason in ("", " \r\n", None):
        answer = page.decide(2, "reject", reason=reason)
        assert answer.status_code == 409
        assert "Please give a reason when you reject." in answer.text
    long = page.decide(2, "reject", reason="x" * 1001)
    assert "longer than 1,000 characters" in long.text and "x" * 1001 in long.text
    assert page.store.decisions == {}
    assert page.decide(2, "reject", reason="No rollback <plan>\x00").status_code == 303
    assert page.store.decisions[2].reason == "No rollback <plan>"
    assert "Reason: No rollback &lt;plan&gt;" in page.client.get("/proposal/2").text
    nothing_released(page)
    assert next(e.problem for e in page.store.events) == "Please give a reason when you reject."  # fmt: skip


@pytest.mark.parametrize("token", [None, "", "made-up"])
def test_missing_or_wrong_token(token):
    page = demo_page()
    assert page.decide(1, "approve", token=token).status_code == 403
    nothing_released(page)
    assert page.store.events == []  # S8: refused before the decision function


def test_a_token_works_once_and_for_its_proposal_only():
    page = demo_page()
    form = {**page.form(1), "verdict": "reject"}
    assert page.client.post("/proposal/2/decision", data=form).status_code == 403
    assert page.client.post("/proposal/1/decision", data=form).status_code == 403
    form = page.form(1)
    assert page.client.post("/proposal/1/decision", data={**form, "verdict": "reject"}).status_code == 409  # fmt: skip
    assert page.client.post("/proposal/1/decision", data={**form, "verdict": "approve"}).status_code == 403  # fmt: skip
    nothing_released(page)


def test_a_token_of_another_session():
    page = demo_page()
    form = {**page.form(1), "verdict": "approve"}
    other = page.browser()
    assert other.post("/code", data={"code": CODE}).status_code == 303
    assert other.post("/proposal/1/decision", data=form).status_code == 403
    nothing_released(page)


def test_double_click():
    page = demo_page()
    form = {**page.form(1), "verdict": "approve"}
    codes = [page.client.post("/proposal/1/decision", data=form).status_code for _ in range(2)]  # fmt: skip
    assert codes == [303, 403] and len(page.store.releases) == 1


def test_changed_hash():
    page = demo_page()
    answer = page.decide(1, "approve", hash="0" * 64)
    assert answer.status_code == 409 and "not the one you saw" in answer.text
    nothing_released(page)
    # the stored content no longer gives the stored hash
    page.store.stored[1] = replace(page.store.stored[1], draft="other text")
    assert page.decide(1, "approve").status_code == 409
    nothing_released(page)
    assert len(page.store.events) == 2


def test_approve_after_reject():
    page = demo_page()
    late = {**page.form(1), "verdict": "approve"}
    assert page.decide(1, "reject", reason="No").status_code == 303
    answer = page.client.post("/proposal/1/decision", data=late)
    assert answer.status_code == 409 and "decided already" in answer.text
    nothing_released(page)
    (event,) = page.store.events
    assert (event.proposal_id, event.verdict, event.decided_by) == (1, "approve", "Kim Muster")  # fmt: skip


def test_by_hand_can_only_be_taken_over(tmp_path):
    store = MemoryStore()
    run_folder(store, folder_with(tmp_path / "in", {"a.txt": "Hello"}))
    page = signed_in(store)
    text = page.client.get("/proposal/1").text
    assert "I'll take care of it" in text and "Approve" not in text and "Reject<" not in text  # fmt: skip
    for verdict in ("approve", "reject", "", "nonsense"):
        assert page.decide(1, verdict, reason="x").status_code == 409
    nothing_released(page)
    assert page.decide(1, "take_over").status_code == 303
    assert "Taken over" in page.client.get("/").text
    nothing_released(page)


def test_take_over_is_for_by_hand_only():
    page = demo_page()
    assert page.decide(1, "take_over").status_code == 409
    nothing_released(page)


def test_8_days_old_approve_and_reject():
    page = demo_page()
    page.now = NOW + days(8)
    text = page.client.get("/proposal/1").text
    assert "older than 7 days" in text and 'value="approve"' not in text
    assert 'value="reject"' in text
    answer = page.decide(1, "approve")
    assert answer.status_code == 409 and "older than 7 days" in answer.text
    nothing_released(page)
    assert page.decide(1, "reject", reason="").status_code == 409
    assert page.decide(1, "reject", reason="Too old").status_code == 303


def test_8_days_old_take_over(tmp_path):
    store = MemoryStore()
    run_folder(store, folder_with(tmp_path / "in", {"a.txt": "Hello"}))
    page = signed_in(store)
    page.now = NOW + days(8)
    assert page.decide(1, "take_over").status_code == 303


def test_exactly_7_days_old():
    page = demo_page()
    page.now = NOW + days(7)
    assert page.decide(1, "approve").status_code == 303


def test_download_only_after_the_approval():
    page = demo_page()
    assert page.client.get("/proposal/1/draft").status_code == 404
    page.decide(1, "reject", reason="No")
    assert page.client.get("/proposal/1/draft").status_code == 404


@pytest.mark.parametrize("number", ["0", "99", "9" * 30, "x", "-1"])
def test_unknown_proposal(number):
    page = demo_page()
    assert page.client.get(f"/proposal/{number}").status_code == 404
    assert page.client.get(f"/proposal/{number}/draft").status_code == 404


def test_a_large_or_broken_form():
    page = demo_page()
    where = "/proposal/1/decision"
    assert page.client.post(where, content=b"x" * 20_001).status_code == 413
    assert page.client.post(where, content="ä".encode()).status_code == 400
    assert page.client.post(where, content="&".join(["a=1"] * 30)).status_code == 400


def test_get_never_decides():
    page = demo_page()
    query = {**page.form(1), "verdict": "approve"}
    assert page.client.get("/proposal/1/decision", params=query).status_code == 405
    nothing_released(page)


def test_without_a_database():
    class Gone(MemoryStore):
        def proposals(self):
            raise psycopg.OperationalError("password of user x")

    answer = signed_in(Gone()).client.get("/")
    assert answer.status_code == 503 and "password" not in answer.text


# ---------------------------------------------------------------- what the page can't cause


def refuse(store, proposal_id=1, proposal_hash=None, verdict="approve"):
    known = store.proposal(proposal_id)
    return decide(
        store,
        PACK,
        NOW,
        mode=DEMO,
        proposal_id=proposal_id,
        proposal_hash=proposal_hash or (known.hash if known else ""),
        verdict=verdict,
        person="Kim",
    ).problem


def test_an_unknown_proposal_is_stored_without_its_number():
    store = MemoryStore()
    for number in (99, 0, -1, 2**63):
        assert refuse(store, number) == f"There is no proposal {number}."
    assert [e.proposal_id for e in store.events] == [None] * 4


def test_the_slower_of_two_decisions_is_refused():
    page = demo_page()

    class Slow(MemoryStore):
        def save_decision(self, d):
            return False

    slow = Slow()
    slow.stored, slow.events = page.store.stored, page.store.events
    assert refuse(slow) == "This proposal has been decided already."
    assert [e.problem for e in slow.events] == ["This proposal has been decided already."]  # fmt: skip
