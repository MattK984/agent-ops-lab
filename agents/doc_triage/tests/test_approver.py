"""The approver: what counts as a decision, what is refused, and what happens after a crash."""

from datetime import UTC, datetime

import httpx
import pytest
from sample_documents import ANSWERS
from support import (
    APPROVER_ID,
    CASES,
    CHAT_ID,
    NOW,
    Clock,
    FakeReader,
    MemoryStore,
    Telegram,
    approver,
    days,
    fill_inbox,
    reply,
    tap,
    triage,
)

from doc_triage.approver import approver_id_from_env, serve
from doc_triage.dates import BERLIN
from doc_triage.telegram import TelegramError


class Desk:
    """One proposal for d07 (grant) or another case, delivered as message 103, and the approver."""

    def __init__(self, tmp_path, case_id="d07"):
        self.store, self.telegram, self.clock = MemoryStore(), Telegram(), Clock()
        inbox = fill_inbox(tmp_path / "in", {f"{case_id}.txt": CASES[case_id].text})
        triage(
            self.store,
            inbox,
            FakeReader({CASES[case_id].text: ANSWERS[case_id]}),
            self.telegram,
        )
        self.approve, self.reject = self.telegram.buttons().values()
        self.message = self.telegram.bodies("sendMessage")[0]["text"]
        self.telegram.calls.clear()
        self.approver = approver(self.store, self.telegram, self.clock)

    def send(self, *updates):
        self.telegram.queue += updates
        self.approver.step()

    @property
    def problems(self):
        return [
            e.detail["problem"] for e in self.store.events if e.kind == "tap_refused"
        ]

    @property
    def answers(self):
        return [b["text"] for b in self.telegram.bodies("answerCallbackQuery")]


@pytest.fixture
def desk(tmp_path):
    return Desk(tmp_path)


def test_approve_releases_the_draft(desk):
    desk.clock.now = datetime(2027, 1, 15, 9, 12, tzinfo=BERLIN)
    desk.send(tap(desk.approve))
    p = desk.store.proposals[1]
    d = desk.store.decisions[1]
    assert (
        d.verdict,
        d.proposal_hash,
        d.telegram_user_id,
        d.message_id,
        d.decided_at,
    ) == (
        "approve",
        p.hash,
        APPROVER_ID,
        103,
        desk.clock.now,
    )
    assert desk.store.releases == [(1, p.hash, desk.clock.now)]
    assert desk.telegram.methods == [
        "getUpdates",
        "answerCallbackQuery",
        "sendDocument",
        "editMessageText",
    ]
    assert desk.answers == ["Approved."]
    file = desk.telegram.bodies("sendDocument")[0]["multipart"]
    assert p.draft in file and 'filename="proposal-1-grant.txt"' in file
    (edit,) = desk.telegram.bodies("editMessageText")
    assert edit["message_id"] == 103
    assert (
        edit["text"]
        == f"{desk.message}\n\n✅ <b>Approved</b> 2027-01-15 09:12 (Europe/Berlin)"
    )
    assert "reply_markup" not in edit  # the buttons go away


def test_reject_releases_nothing(desk):
    desk.send(tap(desk.reject))
    assert desk.store.decisions[1].verdict == "reject"
    assert desk.store.releases == []
    assert "sendDocument" not in desk.telegram.methods
    assert desk.telegram.bodies("editMessageText")[0]["text"].endswith(
        "❌ <b>Rejected</b> 2027-01-15 08:00 (Europe/Berlin)\n"
        "Reply to this message within 7 days to give a reason."
    )


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"user": 1}, "wrong user"),
        ({"chat": 1}, "wrong chat"),
        ({"chat": APPROVER_ID}, "wrong chat"),
        ({"data": "a:1:" + "0" * 16}, "wrong hash"),
        ({"data": "a:99:" + "0" * 16}, "unknown proposal"),
        ({"data": "x"}, "unknown button"),
        ({"data": ""}, "unknown button"),
        ({"data": "a:1:' OR 1=1"}, "unknown button"),
    ],
)
def test_refused_taps_release_nothing_and_are_logged(desk, change, problem, capsys):
    desk.send(tap(**{"data": desk.approve, **change}))
    assert (desk.store.decisions, desk.store.releases) == ({}, [])
    assert desk.problems == [problem]
    (event,) = desk.store.events
    assert event.detail["telegram_user_id"] == change.get("user", APPROVER_ID)
    assert desk.answers == ["Not accepted."]  # without details
    assert f"tap refused: {problem}" in capsys.readouterr().err


def test_a_changed_proposal_is_refused(desk):
    from dataclasses import replace

    desk.store.proposals[1] = replace(desk.store.proposals[1], draft="Something else")
    desk.send(tap(desk.approve))
    assert (desk.store.releases, desk.problems) == ([], ["wrong hash"])


def test_seven_days_are_accepted_and_no_minute_more(tmp_path):
    desk = Desk(tmp_path, "d10")  # decline: no start time that could pass
    desk.clock.now = NOW + days(8)
    desk.send(tap(desk.approve, 1), tap(desk.reject, 2))
    desk.clock.now = NOW + days(7 + 1 / 1440)
    desk.send(tap(desk.approve, 3))
    assert desk.problems == ["older than 7 days"] * 3
    assert (desk.store.decisions, desk.store.releases) == ({}, [])
    desk.clock.now = NOW + days(7)
    desk.send(tap(desk.approve, 4))
    assert len(desk.store.releases) == 1


def test_double_tap_changes_nothing(desk):
    desk.send(tap(desk.approve, 1), tap(desk.approve, 2))
    assert (len(desk.store.decisions), len(desk.store.releases)) == (1, 1)
    assert desk.problems == ["already decided"]
    assert desk.telegram.methods.count("sendDocument") == 1


def test_repeated_update_adds_nothing(desk):
    for update in (tap(desk.approve, 1), tap(desk.approve, 1)):
        desk.approver.handle(update)
    bad = tap(desk.approve, 2, user=1)
    desk.approver.handle(bad)
    desk.approver.handle(bad)
    assert len(desk.store.releases) == 1
    assert desk.problems == ["wrong user"]


def test_approve_after_reject_is_refused(desk):
    desk.send(tap(desk.reject, 1), tap(desk.approve, 2))
    assert desk.store.decisions[1].verdict == "reject"
    assert desk.store.releases == []
    assert desk.problems == ["already decided"]


# ---------------------------------------------------------------- reasons


def reasons(desk):
    return [e.detail["text"] for e in desk.store.events if e.kind == "reject_reason"]


def test_first_reply_is_the_reason(desk):
    desk.send(tap(desk.reject, 1))
    desk.send(reply("Wrong asset", 2), reply("Second thought", 3))
    assert reasons(desk) == ["Wrong asset"]


def test_reason_limits(desk):
    desk.send(tap(desk.reject, 1))
    desk.clock.now = NOW + days(7.01)
    desk.send(reply("Too late", 2))
    assert reasons(desk) == []
    desk.clock.now = NOW + days(7)
    desk.send(reply("x" * 1001, 3))
    assert reasons(desk) == ["x" * 1000]


@pytest.mark.parametrize(
    "change",
    [{"user": 1}, {"chat": 1}, {"to": None}, {"to": 555}, {"text": "  "}],
)
def test_other_messages_are_ignored_and_not_stored(desk, change):
    desk.send(tap(desk.reject, 1))
    before = list(desk.store.events)
    desk.send(reply(**{"text": "private", **change}))
    assert desk.store.events == before


def test_reply_without_a_rejection_is_not_a_reason(desk):
    desk.send(reply("Hm", 1))
    desk.send(tap(desk.approve, 2))
    desk.send(reply("Hm", 3))
    assert reasons(desk) == []


# ---------------------------------------------------------------- updates, crashes and outages


def test_an_update_is_confirmed_only_after_it_is_stored(desk):
    desk.send(tap(desk.approve, 70))
    first = desk.telegram.bodies("getUpdates")[0]
    assert "offset" not in first
    assert first["allowed_updates"] == ["callback_query", "message"]
    desk.approver.step()
    assert desk.telegram.bodies("getUpdates")[1]["offset"] == 71
    assert desk.telegram.queue == []
    # after a quiet week Telegram may count from a lower number: the old offset is dropped
    desk.approver.step()
    assert "offset" not in desk.telegram.bodies("getUpdates")[2]


def test_catch_up_after_a_crash(desk):
    desk.telegram.fail = {
        "sendDocument": (500, "down"),
        "editMessageText": (500, "down"),
    }
    desk.send(tap(desk.approve))
    assert len(desk.store.releases) == 1  # stored before anything was sent
    desk.telegram.fail.clear()
    desk.telegram.calls.clear()
    restarted = approver(desk.store, desk.telegram, desk.clock)
    restarted.catch_up()
    assert desk.telegram.methods == ["sendDocument", "editMessageText"]
    restarted.catch_up()
    assert len(desk.telegram.calls) == 2


def test_a_failed_edit_does_not_send_the_file_again(desk):
    desk.telegram.fail = {"editMessageText": (502, "bad gateway")}
    desk.send(tap(desk.approve))
    desk.approver.catch_up()
    assert desk.telegram.methods.count("sendDocument") == 1
    assert desk.telegram.methods.count("editMessageText") == 2


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("Bad Request: message is not modified", "message_edited"),
        ("Bad Request: message to edit not found", "edit_given_up"),
    ],
)
def test_an_edit_that_cannot_work_is_not_repeated(desk, text, kind):
    desk.telegram.fail = {"editMessageText": (400, text)}
    desk.send(tap(desk.approve))
    desk.approver.catch_up()
    assert [e.kind for e in desk.store.events] == ["draft_sent", kind]
    assert desk.telegram.methods.count("editMessageText") == 1


def test_an_answer_that_comes_too_late_changes_nothing(desk):
    desk.telegram.fail = {"answerCallbackQuery": (400, "query is too old")}
    desk.send(tap(desk.approve))
    assert len(desk.store.releases) == 1
    assert "sendDocument" in desk.telegram.methods


def test_serve_catches_up_first_and_survives_an_outage(desk):
    calls = []

    def step():
        calls.append("step")
        if len(calls) == 2:
            raise TelegramError("telegram getUpdates: ConnectError")
        raise KeyboardInterrupt if len(calls) > 3 else TelegramError("x")

    desk.approver.catch_up = lambda: calls.append("catch_up")
    desk.approver.step = step
    pauses = []
    with pytest.raises(KeyboardInterrupt):
        serve(desk.approver, pauses.append)
    assert calls[:2] == ["catch_up", "step"] and pauses == [10, 10]


def test_connection_errors_do_not_show_the_token(desk):
    def broken(request):
        raise httpx.ConnectError(f"cannot reach {request.url}")

    desk.telegram.bot._client = httpx.Client(transport=httpx.MockTransport(broken))
    with pytest.raises(TelegramError) as e:
        desk.approver.step()
    assert str(e.value) == "telegram getUpdates: ConnectError"


# ---------------------------------------------------------------- settings and imports


def test_missing_settings_are_named():
    env = {
        "DOCS_BOT_TOKEN": "x",
        "DOCS_APPROVER_ID": str(APPROVER_ID),
        "DOCS_APPROVER_CHAT_ID": str(CHAT_ID),
    }
    assert approver_id_from_env(env) == APPROVER_ID
    with pytest.raises(
        SystemExit, match="not set: DOCS_APPROVER_ID, DOCS_APPROVER_CHAT_ID"
    ):
        approver_id_from_env({"DOCS_BOT_TOKEN": "x"})
    with pytest.raises(SystemExit, match="DOCS_APPROVER_ID must be a number"):
        approver_id_from_env({**env, "DOCS_APPROVER_ID": "@me"})


def test_the_approver_loads_no_model_code():
    import subprocess
    import sys

    code = (
        "import sys, doc_triage.approver, doc_triage.db; "
        "print([m for m in sys.modules if m.split('.')[0] in ('langchain_core', 'langgraph', "
        "'langsmith', 'anthropic', 'langchain_anthropic')])"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    assert out.stdout.strip() == "[]"


# ---------------------------------------------------------------- no late grant (rule added after review)

START = datetime(2027, 1, 19, 9, 0, tzinfo=BERLIN)  # of the session in d07


def test_no_grant_after_the_session_start(desk):
    desk.clock.now = datetime(2027, 1, 19, 9, 1, tzinfo=BERLIN)
    desk.send(tap(desk.approve, 1))
    assert (desk.store.decisions, desk.store.releases) == ({}, [])
    assert desk.problems == ["session start has passed"]
    assert desk.answers == ["Session start has passed. Please reject."]
    desk.send(tap(desk.reject, 2))  # still works
    assert desk.store.decisions[1].verdict == "reject"


def test_a_grant_up_to_the_session_start(desk):
    desk.clock.now = START
    desk.send(tap(desk.approve))
    assert len(desk.store.releases) == 1


def test_the_start_is_local_time(desk):
    """08:30 UTC is 09:30 in Berlin."""
    desk.clock.now = datetime(2027, 1, 19, 8, 30, tzinfo=UTC)
    desk.send(tap(desk.approve))
    assert desk.problems == ["session start has passed"]


def test_only_grants_look_at_the_start(tmp_path):
    desk = Desk(tmp_path, "d11")  # decline, with a start on 2027-01-22
    desk.clock.now = datetime(2027, 1, 22, 7, 59, tzinfo=BERLIN)
    desk.store.proposals[1].facts["fields"]["start"]["value"] = "2027-01-01T00:00"
    from dataclasses import replace

    from doc_triage.store import proposal_hash

    p = desk.store.proposals[1]
    new = proposal_hash(p.document.sha256, p.facts, p.next_step, p.draft)
    desk.store.proposals[1] = replace(p, hash=new)
    desk.send(tap(f"a:1:{new[:16]}"))
    assert len(desk.store.releases) == 1
