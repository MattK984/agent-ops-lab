"""The answers: Appendix B of the spec on the committed sample, then exit codes, times, tiers, long lists
and inert text."""

import json
import subprocess
import sys
from datetime import date, timedelta

import pytest
from helpers import World, analysis, cve_row, event, grant, item, proposal, run_ask, utc
from sample_hive import HERE, NOW, QUESTIONS, sample_memory

from hive.sources import docs


@pytest.fixture(scope="module")
def memory():
    return sample_memory()


def ask(memory, question):
    code, text = run_ask(memory, question)
    assert code == 0
    return text


def data(memory, question):
    return json.loads(ask(memory, question + " --json"))["answer"]


def section(text, title):
    return text.split(f"\n## {title}\n")[1].split("\n## ")[0].strip().splitlines()


# ---------------------------------------------------------------- Appendix B


def test_1_remote_access_server(memory):
    text = ask(memory, QUESTIONS[0])
    assert "\n10 P1, 1 P2, 6 P3, 1 P4 open\n" in text
    assert section(text, "Documents")[:2] == [
        (
            "- d03.txt: advisory, next step: ticket (an asset of the plant is named), no decision yet "
            "[docs.proposals#3, unconfirmed]"
        ),
        (
            "  - sent by Lindtal Remote Services, as stated in the document "
            "[docs.proposals#3, unconfirmed]"
        ),
    ]
    (news,) = section(text, "News on open CVEs")
    assert news.startswith("- Made-up news: remote access servers without VxLAN fix")
    assert news.endswith("names CVE-2024-39570 [news.items#1, source]")


def test_2_cve(memory):
    text = ask(memory, QUESTIONS[1])
    (line,) = [x for x in text.splitlines() if x.startswith("- P1 CVE-2024-39570")]
    assert line.startswith("- P1 CVE-2024-39570 on ra-gw-01, open (rule P2, ")
    assert line.endswith("[cve.analyses#171, unconfirmed]")
    assert "- d03.txt: " in text and "[news.items#1, source]" in text


def test_3_supplier(memory):
    text = ask(memory, QUESTIONS[2])
    documents = [x for x in section(text, "Documents") if x.startswith("- ")]
    assert [x.split(":")[0] for x in documents] == ["- d03.txt", "- d12.txt"]
    assert section(text, "Assets named or accessed") == [
        "- mes-01: no open P1 [docs.proposals#12, source]",
        "- ra-gw-01: 10 open P1 [docs.proposals#3, source]",
    ]
    lines = section(text, "Open P1 on these assets")
    p1, why = lines[::2], lines[1::2]
    assert len(p1) == 10 and all(" on ra-gw-01, open " in x for x in p1)
    assert len(why) == 10 and all(x.startswith("  - why: rule P") for x in why)


def test_4_press_controller(memory):
    text = ask(memory, QUESTIONS[3])
    assert "\n1 P1, 1 P2, 1 P3, 0 P4 open\n" in text
    (p1,) = [x for x in text.splitlines() if x.startswith("- P1 ")]
    assert p1.startswith("- P1 CVE-2024-5535 ") and "[cve.analyses#220, " in p1
    documents = [x for x in section(text, "Documents") if x.startswith("- ")]
    assert [x.split(":")[0] for x in documents] == ["- d01.txt", "- d07.txt"]
    assert "d16" not in text
    assert section(text, "Remote access granted") == [
        (
            "- Nordhang Press Systems on plc-press-01: 2027-01-19 09:00 to 11:00 CET (past) "
            "[docs.releases#1, approved]"
        )
    ]


def test_5_rejected_request(memory):
    text = ask(memory, QUESTIONS[4])
    lines = section(text, "Documents")
    at = next(i for i, x in enumerate(lines) if x.startswith("- d11.txt"))
    assert lines[at] == (
        "- d11.txt: access request, next step: decline (access is only possible through the plant's "
        "own remote access server) [docs.proposals#11, unconfirmed]"
    )
    assert lines[at + 1].startswith(
        "  - sent by Tannau Packaging Machines (in the document: Tannau Verpackungsmaschinen)"
    )
    assert lines[at + 3] == (
        "  - rejected by the operator on 2027-01-18 09:40 CET [docs.decisions#2, approved]"
    )
    assert section(text, "Remote access granted") == ["none"]


@pytest.mark.parametrize(
    ("number", "line", "source"),
    [
        (6, "- P2 CVE-2025-22226 on srv-virt-01, open ", "[cve.analyses#254, "),
        (7, "- P1 CVE-2025-22226 on srv-virt-01, open ", "[cve.analyses#1174, "),
    ],
)
def test_6_and_7_before_and_after(memory, number, line, source):
    found = section(ask(memory, QUESTIONS[number - 1]), "Assessed on")
    assert len(found) == 4 and found[2].startswith(line) and source in found[2]
    assert found[3].startswith("  - why: ") and source in found[3]


def test_8_accepted_risk(memory):
    lines = section(ask(memory, QUESTIONS[7]), "Risk decisions")
    assert lines[0] == (
        "- CVE-2026-144371 on scada-01: risk accepted by demo: plant manager until 2027-01-16 "
        "(synthetic) [cve.finding_events#1, approved]"
    )
    assert lines[-1] == (
        "  - does it still hold? Ask `python -m cve_triage.explain CVE-2026-144371 scada-01`"
    )
    assert "expired" not in "\n".join(lines)  # decided by explain alone


def test_9_only_confirmed_facts(memory):
    text = ask(memory, QUESTIONS[8])
    assert (
        "Only source and approved facts. Hidden: 29, and 29 more that depend on a hidden one.\n"
        in text
    )
    assert "\n0 P1, 0 P2, 40 P3, 2 P4 open among the facts shown\n" in text
    assert "unconfirmed" not in text
    assert "\n18 P1, 11 P2, 40 P3, 2 P4 open\n" in ask(memory, "asset fw-ot-01")


def test_10_unknown_asset(memory):
    code, text = run_ask(memory, QUESTIONS[9])
    assert code == 3 and text.endswith("# Asset pump-99\n\nnot found in the memory\n")


def test_the_sample_script_prints_all_ten_answers():
    done = subprocess.run(
        [sys.executable, str(HERE / "sample_hive.py")],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert (done.returncode, done.stderr) == (0, "")
    for number, question in enumerate(QUESTIONS, 1):
        assert f"===== {number}. ask {question}\n" in done.stdout


# ---------------------------------------------------------------- arguments and exit codes


@pytest.mark.parametrize(
    "question",
    [
        "asset PUMP",
        "asset ra-gw",
        "cve CVE-1999-0001",
        "supplier lindta",
        "supplier Nobody",
        "asset ra-gw-01 --as-of 2020-01-01T00:00Z",
    ],
)
def test_unknown_or_not_yet_known(memory, question):
    code, text = run_ask(memory, question)
    assert code == 3 and "not found in the memory" in text
    code, text = run_ask(memory, question + " --json")
    assert code == 3 and json.loads(text)["found"] is False


@pytest.mark.parametrize(
    ("question", "message"),
    [
        ("asset a --as-of 2026-12-22T13:00", "has no time zone"),
        ("changes --since 2026-12-22", "has no time zone"),
        ("changes --since yesterday", "is not a time"),
        ("changes", "--since"),
        ("asset a --tier trusted", "source,approved,unconfirmed"),
        ("asset a --tier ''", "source,approved,unconfirmed"),
        ("", "required"),
    ],
)
def test_wrong_arguments(memory, question, message, capsys):
    with pytest.raises(SystemExit) as stopped:
        run_ask(memory, question)
    assert stopped.value.code == 2 and message in capsys.readouterr().err


def test_ids_and_names(memory):
    want = ask(memory, "supplier tannau")
    for name in (
        "'Tannau Packaging Machines'",
        "Tannau Packaging  machines",
        "'tannau verpackungsmaschinen'",
    ):
        assert ask(memory, f"supplier {name}") == want
    assert ask(memory, "cve cve-2024-39570") == ask(memory, "cve CVE-2024-39570")


# ---------------------------------------------------------------- old data


@pytest.mark.parametrize(("hours", "old"), [(26, False), (26.1, True)])
def test_old_data_after_26_hours(memory, hours, old):
    now = NOW + timedelta(hours=hours)
    text = run_ask(memory, "asset ra-gw-01", now)[1]
    assert text.startswith("Last successful sync: inventory 2027-01-20 12:00 CET, ")
    assert ("**Old data:**" in text) == old
    head = json.loads(run_ask(memory, "asset pump-99 --json", now)[1])["synced"]
    assert head["cve"] == {"last_success": "2027-01-20T12:00:00+01:00", "old": old}


def test_never_synced():
    text = World().ask("asset a")
    assert (
        "Last successful sync: inventory never, docs never, cve never, news never"
        in text
    )


# ---------------------------------------------------------------- tiers


def test_what_depends_on_a_hidden_fact_is_hidden_too(memory):
    text = ask(memory, "supplier lindtal --tier source,approved")
    assert "d03" not in text and "ra-gw-01" not in text
    assert "Hidden: 14, and 13 more that depend on a hidden one.\n" in text
    assert data(memory, "supplier lindtal --tier approved")["documents"] == []


def test_the_filter_never_shows_an_older_confirmed_state():
    w = World()
    w.analyses = [
        analysis(1, 1, model="rule-only", final_priority="P3"),
        analysis(2, 2, final_priority="P1"),
    ]
    w.sync()
    text = w.ask("asset asset-1 --tier source")
    assert "none among the facts shown" in text and "- P3" not in text
    assert "Hidden: 1, and 1 more that depend on a hidden one.\n" in text


# ---------------------------------------------------------------- long lists and changes


def test_long_lists_keep_every_p1(memory):
    lines = section(ask(memory, "asset scada-01"), "Findings")
    assert lines[0] == "10 P1, 307 P2, 184 P3, 8 P4 open"
    assert [x[2:4] for x in lines[2:-1:2]] == ["P1"] * 10 + ["P2"] * 10
    assert all(x.startswith("  - why: rule P") for x in lines[3:-1:2])
    assert lines[-1] == "- and 489 more, not shown here"
    assert len(data(memory, "asset scada-01")["findings"]["list"]) == 509


def test_changes_oldest_first(memory):
    text = ask(memory, "changes --since 2027-01-18T07:30Z")
    lines = [x for x in text.splitlines() if x.startswith("- ")]
    # d07 is approved at 08:30 UTC; d12 and d13 were read at 07:00 UTC
    assert lines[0].startswith("- 2027-01-18 09:30 CET: document 91ee11484840 approved")
    assert "remote access granted: Nordhang Press Systems on plc-press-01" in lines[1]
    assert lines[2].startswith("- 2027-01-18 09:40 CET: document b07a0b8c96f5 rejected")
    found = data(memory, "changes --since 2027-01-18T07:30Z")["facts"]
    assert len(found) == 20
    assert [f["known_at"] for f in found] == sorted(f["known_at"] for f in found)
    assert f"- and {20 - 10} more, not shown here" in text


def test_changes_include_what_is_already_replaced(memory):
    found = data(memory, "changes --since 2026-12-22T00:00Z --as-of 2026-12-22T17:30Z")
    mine = [
        (f["source"], f["value"]["final_priority"])
        for f in found["facts"]
        if f["predicate"] == "assessed_on" and f["subject"]["key"] == "CVE-2025-22226"
    ]
    assert mine == [("cve.analyses#254", "P2"), ("cve.analyses#1174", "P1")]


def test_changes_excludes_the_time_itself_and_filters_tiers(memory):
    at = "2026-12-22T17:10:00Z"
    question = f"changes --since {at} --as-of 2027-01-10T00:00Z"
    assert data(memory, question)["facts"] == []
    text = ask(memory, "changes --since 2027-01-19T12:00Z --tier source")
    assert "Only source facts. Hidden: 1.\n" in text


# ---------------------------------------------------------------- text from outside

EVIL = "# Alert\n<b>x</b> [link](https://evil.example/a) www.evil.example"
SHOWN = r"\# Alert \<b\>x\</b\> \[link\](https:\//evil.example/a) www\.evil.example"


@pytest.fixture
def hostile():
    w = World()
    w.analyses = [analysis(1, 1, recommended_action="Block\n# port `502`")]
    w.cves = [cve_row()]
    w.news = [item(title=EVIL, url="https://news.example/`x`", cves=["CVE-2026-1001"])]
    w.events = [
        event(
            1,
            "decision",
            "risk_accepted",
            actor=EVIL,
            valid_until=date(2027, 3, 1),
            risk=EVIL,
            options=[EVIL],
            note=EVIL,
        )
    ]
    w.docs = docs.DocsRows(
        proposals=[
            proposal(1, file_name=EVIL, sender=EVIL, cves=["CVE-2026-1001"]),
            grant(2, "2027-01-21T09:00", "2027-01-21T10:00", company=EVIL),
        ],
        releases=[docs.ReleaseRow(1, 2, utc(2027, 1, 18, 9))],
    )
    assert w.sync().exit_code == 0
    return w


@pytest.mark.parametrize(
    "question",
    [
        "asset asset-1",
        "cve CVE-2026-1001",
        f"supplier '{EVIL}'",
        "changes --since 2027-01-01T00:00Z",
        "overview",
    ],
)
def test_text_from_outside_is_printed_inert(hostile, question):
    text = hostile.ask(question)
    assert SHOWN in text
    for active in ("<b>", "[link]", "\n# Alert", "https://evil", "www.evil"):
        assert active not in text
    assert text.count("\n# ") == 1  # our own title


def test_a_decision_note_is_one_escaped_line(hostile):
    assert f"\n  - note: {SHOWN} [cve.finding_events#1, approved]\n" in hostile.ask(
        "cve CVE-2026-1001"
    )


def _outside_untrusted(value):
    if isinstance(value, dict):
        return [
            x
            for k, v in value.items()
            if k != "untrusted_text"
            for x in _outside_untrusted(v)
        ]
    if isinstance(value, list):
        return [x for v in value for x in _outside_untrusted(v)]
    return [str(value)]


@pytest.mark.parametrize(
    "question",
    ["asset asset-1", "cve CVE-2026-1001", "changes --since 2027-01-01T00:00Z"],
)
def test_json_keeps_outside_text_apart(hostile, question):
    found = hostile.data(question)
    marked = json.dumps(found)
    for name in ("file_name", "title", "url", "note", "actor", "recommended_action"):
        assert f'"{name}": ' in marked
    outside = " ".join(_outside_untrusted(found["answer"]))
    assert "evil" not in outside and "news.example" not in outside
    assert "port" not in outside


def test_json_of_a_supplier_keeps_the_name_apart(hostile):
    found = hostile.data(f"supplier '{EVIL}'")
    assert found["answer"]["untrusted_text"]["supplier_name"].startswith("# Alert ")
    assert "evil" not in " ".join(_outside_untrusted(found))
