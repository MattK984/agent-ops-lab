"""The document triage and the memory together, over local HTTP and without a database."""

import json
import re

import pytest
from doc_triage import briefing
from doc_triage.decide import GRANT, Decision
from doc_triage.memory import McpMemory, NotAsked, Question, names_person
from doc_triage.store import MemoryStore as DocsStore
from helpers import World, analysis, cve_row, run_ask
from mcp_helpers import CHAT, TRIAGE, Lines, opened, running, tools
from sample_hive import NOW, docs_rows, sample_memory, sync
from whole_way import at, proposals, whole_way

from hive.memory import MemoryStore
from hive.questions import Asker
from hive.sources import docs

START, END = at(19, 10), at(19, 12)
ASKED = Question(
    ("plc-press-01", "scada-01"), "Auental Automation", ("CVE-2024-5535",), START, END
)


@pytest.fixture(scope="module")
def memory():
    return sample_memory()


def test_the_whole_way(tmp_path):
    documents, known = DocsStore(), MemoryStore()

    def sync_memory(now):
        result = sync(known, now, docs=lambda: docs_rows(documents))
        assert result.exit_code == 0

    whole_way(
        documents,
        documents,
        lambda: proposals(documents),
        sync_memory,
        lambda: opened(known),
        tmp_path,
    )


def test_the_client_gets_the_json_of_the_command_line(memory):
    lines = Lines()
    with running(tools(lambda: opened(memory), lines)) as url:
        found = McpMemory(f"{url}/mcp", TRIAGE)(ASKED)
    question = (
        "briefing --asset plc-press-01 --asset scada-01 --supplier 'Auental Automation' "
        f"--cve CVE-2024-5535 --from {START.isoformat()} --to {END.isoformat()} --json"
    )
    assert found == json.loads(run_ask(memory, question)[1])
    known = briefing.look_up(lambda _: found, ASKED, NOW)
    assert (known.status, known.reason) == ("answered", None)


@pytest.mark.parametrize(
    "asked",
    [
        Question(("ra-gw-01",)),
        Question(("ra-gw-01", "pump-99"), "Nobody Ltd"),
        Question(("pump-99",), None, (), START, END),
        Question(("bkp-01", "fw-ot-01"), "tannau", ("CVE-2024-40711",)),
    ],
)
def test_real_answers_pass_the_check_of_the_triage(memory, asked):
    with running(tools(lambda: opened(memory), Lines())) as url:
        known = briefing.look_up(McpMemory(f"{url}/mcp", TRIAGE), asked, NOW)
    assert known.status == "answered"
    briefing.apply(Decision(GRANT, "x"), known, NOW)


def refused(url, token=TRIAGE, seconds=5.0, asked=ASKED):
    return McpMemory(f"{url}/mcp", token, seconds)(asked)


def test_a_wrong_token(memory, capsys):
    lines = Lines()
    with running(tools(lambda: opened(memory), lines)) as url:
        assert refused(url, CHAT[:-1] + "0") == NotAsked("not allowed")
    assert not lines.questions()
    err = capsys.readouterr().err
    assert "doc-triage: shared memory not asked: not allowed (HTTP 401)" in err
    assert CHAT[:-1] not in err


def test_a_database_that_is_down(capsys):
    def broken():
        raise OSError("host db.internal")

    with running(tools(broken, Lines())) as url:
        assert refused(url) == NotAsked("no answer")
    assert "db.internal" not in capsys.readouterr().err


def test_a_slow_memory(memory):
    def slow():
        import time

        time.sleep(1.0)
        return opened(memory)

    with running(tools(slow, Lines())) as url:
        assert refused(url, seconds=0.5) == NotAsked("too slow")


def test_an_answer_that_is_too_long():
    w = World()
    ids = [f"CVE-2026-{n}" for n in range(1000, 1100)]
    w.cves = [cve_row(cve_id=c, kev_added=NOW.date()) for c in ids]
    w.analyses = [
        analysis(n, 1, cve_id=c, recommended_action="Block it. " * 40)
        for n, c in enumerate(ids, 1)
    ]
    w.sync()
    with running(tools(lambda: opened(w.store), Lines())) as url:
        assert refused(url, asked=Question(("asset-1",))) == NotAsked("no answer")


def test_the_copy_of_the_check_for_a_name():
    """names_person in doc_triage/memory.py is a copy of _names_person here (C5)."""
    names = [
        "Jana Beispiel", "Beispiel, Jana", "JANA  beispiel GmbH", "Beispiel GmbH", "Service (Jana) Beispiel",
        "Janas Beispiel", "", " ", "Auental Automation", "beispiel; jana: x", "J. Beispiel", "Jana\nBeispiel",
    ]  # fmt: skip
    persons = ["Jana Beispiel", "Beispiel", " jana  beispiel ", None, "", "J. Beispiel"]
    results = {
        (n, p): (names_person(n, p), docs._names_person(n, p))
        for n in names
        for p in persons
    }
    assert all(a == b for a, b in results.values())
    assert {a for a, _ in results.values()} == {True, False}


def test_the_versions_of_the_sdk_are_the_same():
    from sample_hive import REPO

    found = [
        re.search(r'"(mcp[^"]*)"', (REPO / p / "pyproject.toml").read_text())[1]
        for p in ("hive", "agents/doc_triage")
    ]
    assert found[0] == found[1]
    assert hasattr(Asker, "briefing")
