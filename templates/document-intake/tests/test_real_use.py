"""Real use next to the demo: the time that counts, what each refuses, and the commands that messages name."""

from datetime import datetime, timedelta

import pytest
from support import (
    CLOCK,
    DOCUMENTS,
    NOW,
    PACK,
    MadeReader,
    Page,
    days,
    folder_with,
    run_folder,
    signed_in,
    stored_answers,
)

from intake import audit
from intake.dates import BERLIN
from intake.mode import DEMO, REAL
from intake.store import MemoryStore
from intake.worker import EXPIRED, run

# c01 asks for March 20, 2027, 08:00
START = datetime(2027, 3, 20, 8, 0, tzinfo=BERLIN)
MINUTE = timedelta(minutes=1)


def real_store(now, folder=DOCUMENTS):
    store = MemoryStore()
    code, lines = run_folder(store, folder, MadeReader(), now=now, mode=REAL)
    assert code == 0, lines
    return store


def test_the_rules_take_the_time_of_the_intake():
    store = real_store(NOW)
    p = store.stored[1]
    assert (p.clock, p.clock.tzinfo, p.created_at) == (NOW, BERLIN, NOW)
    assert p.facts["clock"] == "2026-12-28 10:30"  # Berlin
    assert p.next_step == "schedule"
    # five days before the start, and one minute later
    assert real_store(START - days(5)).stored[1].next_step == "schedule"
    late = real_store(START - days(5) + MINUTE).stored[1]
    assert (late.next_step, late.facts["hits"][0]["rule"]) == ("ask", "A5")


def test_the_time_is_that_of_each_document():
    times = iter(NOW + timedelta(minutes=n) for n in range(100))
    store = MemoryStore()
    code = run(PACK, DOCUMENTS, MadeReader(), store, None, lambda: next(times), lambda line: None, mode=REAL)  # fmt: skip
    assert code == 0
    clocks = [p.clock for p in store.stored.values()]
    assert clocks == sorted(set(clocks))


def test_an_approval_one_minute_after_the_start():
    """Real use refuses it, the demo allows it. The proposal itself is only five days old."""
    page = signed_in(real_store(START - days(5)), mode=REAL)
    page.now = START + MINUTE
    assert "The planned start has passed" in page.client.get("/").text
    text = page.client.get("/proposal/1").text
    assert 'value="approve"' not in text and 'value="reject"' in text
    answer = page.decide(1, "approve")
    assert answer.status_code == 409 and "The planned start has passed" in answer.text
    assert page.store.releases == {}
    assert page.decide(1, "reject", reason="Too late").status_code == 303

    demo = MemoryStore()
    run_folder(demo, now=START - days(5))
    page = signed_in(demo)
    page.now = START + MINUTE
    assert page.decide(1, "approve").status_code == 303


def test_until_the_start_an_approval_is_fine():
    page = signed_in(real_store(START - days(5)), mode=REAL)
    page.now = START
    assert page.decide(1, "approve").status_code == 409  # it has to lie ahead
    page.now = START - MINUTE
    assert page.decide(1, "approve").status_code == 303


def test_neither_takes_the_reader_or_the_clock_of_the_other():
    store = MemoryStore()
    with pytest.raises(SystemExit, match="error: real use refuses stored answers"):
        run_folder(store, reader=stored_answers(), mode=REAL)
    with pytest.raises(SystemExit, match="error: the demo refuses a model"):
        run_folder(store, reader=MadeReader(), mode=DEMO)
    for mode, reader, clock in ((REAL, MadeReader(), CLOCK), (DEMO, stored_answers(), None)):  # fmt: skip
        with pytest.raises(SystemExit, match="error: a fixed clock is for the demo"):
            run(PACK, DOCUMENTS, reader, store, clock, mode=mode)
    assert store.stored == {}


def test_the_number_comes_first(tmp_path):
    folder = folder_with(tmp_path / "in", {"a.pdf": "x"})
    store = MemoryStore()
    assert run_folder(store, folder, MadeReader(), mode=REAL)[1] == [
        "No new document, so nothing is sent to the model provider.",
        "a.pdf: refused, not a .txt or .md file",
    ]


def test_a_document_that_fails_names_the_page(tmp_path):
    class Broken(MemoryStore):
        def save_proposal(self, p):
            if p.document.name == "c05.txt":
                raise ValueError("secret detail")
            return super().save_proposal(p)

    assert run_folder(Broken(), DOCUMENTS, MadeReader(), mode=REAL) == (
        1,
        [
            "3 new documents will be sent to the model provider (Anthropic), with the full text.",
            "c01.txt: proposal 1, next step schedule",
            "c05.txt: failed, nothing stored (ValueError)",
            "c08.txt: proposal 2, next step escalate",
            (
                "error: A document could not be processed, see above. See what is stored with "
                "./intake.sh review --real."
            ),
        ],
    )


def test_a_file_name_can_not_add_a_line(tmp_path):
    folder = folder_with(tmp_path / "in", {"a\nerror: made up.txt": "Hello"})
    lines = run_folder(MemoryStore(), folder)[1]
    assert lines == ["a error: made up.txt: proposal 1, next step by_hand"]


def test_expired_proposals_in_real_use():
    store = real_store(NOW)
    assert run_folder(store, reader=MadeReader(), now=NOW + days(8), mode=REAL) == (
        0,
        [
            "No new document, so nothing is sent to the model provider.",
            (
                f"{EXPIRED} You can still reject them or take them over. A document with a changed text counts as a "
                "new one."
            ),
        ],
    )


# ---------------------------------------------------------------- the page


def test_the_line_at_the_top():
    text = signed_in(real_store(NOW), mode=REAL).client.get("/").text
    assert (
        "Real use: answers come from a model and can be wrong. Made-up documents only."
        in text
    )
    assert "Demo" not in text and "answer of the model made-model<" in text


def test_every_message_names_the_command_for_real_use():
    class Gone(MemoryStore):
        def proposals(self):
            import psycopg

            raise psycopg.OperationalError("gone")

    page = Page(Gone(), mode=REAL)
    texts = [page.client.get("/").text]
    assert (
        "Open the link that ./intake.sh run or ./intake.sh review --real has printed."
        in texts[0]
    )
    page.sign_in()
    texts.append(page.client.get("/").text)
    assert "Run ./intake.sh review --real, sign in again" in texts[1]
    for _ in range(11):
        texts.append(page.sign_in("wrong").text)
    assert (
        "Too many wrong codes. ./intake.sh review --real starts the page" in texts[-1]
    )
    assert not any("./intake.sh demo" in t or "reset" in t for t in texts)
    assert "./intake.sh reset" not in REAL.expired


def test_the_same_in_the_demo():
    page = Page(MemoryStore())
    assert "Open the link that ./intake.sh demo or ./intake.sh review has printed." in page.client.get("/").text  # fmt: skip


def test_the_audit_names_model_prompt_version_and_tokens():
    found = real_store(NOW).history(1)
    assert found is not None
    text = audit.render(found, REAL)
    assert (
        "  source: answer of the model made-model\n  tokens: 1000 in, 200 out\n"
        "  prompt version: intake-v1-made\n"
    ) in text
    assert "Clock of the rules\n  2026-12-28 10:30 (Europe/Berlin)\n" in text


def test_the_page_of_real_use_needs_a_name(monkeypatch):
    """S1: it stops before it connects to anything."""
    from intake.web import app

    for name, value in (
        ("INTAKE_MODE", "real"),
        ("INTAKE_PACK", str(PACK.folder)),
        ("INTAKE_CLOCK", ""),
        ("REVIEWER_NAME", ""),
    ):
        monkeypatch.setenv(name, value)
    with pytest.raises(SystemExit, match="error: REVIEWER_NAME is not set"):
        app.main()
    monkeypatch.delenv("INTAKE_MODE")
    with pytest.raises(SystemExit, match="error: INTAKE_MODE must be demo or real"):
        app.main()
