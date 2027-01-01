"""The evidence pack (PROJ-31) without a database: the seven tests, the JSON, the Markdown and the sample."""

import copy
import hashlib
import io
import json
import re
import sys
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
import sample_evidence
import yaml
from evidence_support import LOGIN, chain, content, played, signed
from test_decision_cases import CASES, CVE, PLANT

from cve_triage import evidence, explain, ledger
from cve_triage.db import RISK_OWNER, trigger_problem
from cve_triage.evidence import FAILED, MISSING, NOT_APPLICABLE, PASSED, judge, worst

REGISTER = evidence.REGISTER.read_bytes()
DOCS = Path(__file__).resolve().parents[3] / "docs" / "cve-triage"
ASSET, TODAY = "fw-ot-01", date(2027, 2, 1)
FOUND = {"day": date(2027, 1, 11), "do": "found", "score": 7.2, "priority": "P2"}
ACCEPT = {
    "day": date(2027, 1, 12),
    "do": "accept",
    "until": date(2027, 3, 20),
    "control": 1,
}
FORBIDDEN = re.compile(r"%|\bcompliant\b|\bcertified\b|\bconform", re.IGNORECASE)


def facts(*steps, today=TODAY, more=None):
    return played(ASSET, [FOUND, *(steps or [ACCEPT])], today, more)


def results(f):
    return {t: worst(reasons) for t, reasons in judge(f).items()}


def texts(f, test, result=None):
    return [r.text for r in judge(f)[test] if result in (None, r.result)]


def pack_of(f):
    return evidence.build(f, REGISTER)


def markdown(pack):
    return evidence.render(pack, "0" * 64)


def event_text(f, event, **other):
    """Its content in the ledger; the history of a pair leaves these three columns out."""
    left_out = {"cve_id": f.cve_id, "host_id": f.host_id, "detail": {}}
    return content({**left_out, **event, **other})


def with_events(f, change):
    """The events changed after they were recorded; the ledger stays."""
    events = copy.deepcopy(f.history["events"])
    change(events)
    source = {
        e["id"]: event_text(f, e) for e in events if e["reason"] != "analysis_approved"
    }
    return replace(
        f,
        history={**f.history, "events": events},
        ledger=replace(f.ledger, source=source, existing={e["id"] for e in events}),
    )


# ---------------------------------------------------------------- the frozen cases


def expected_results(case):
    """T-15-02 and T-15-03 from the confirmed status, the failed checks and the last acceptance (C2, C4)."""
    status, failed = case["expected"]["status"], case["expected"]["failed"]
    if status == "not open":
        return NOT_APPLICABLE, NOT_APPLICABLE
    if status in ("none", "revoked"):
        return MISSING, MISSING
    accept = [s for s in case["steps"] if s["do"] == "accept"][-1]
    if status == "expired":
        runs = FAILED
    else:
        runs = PASSED if "control" in accept else MISSING
    holds = FAILED if failed else MISSING if accept.get("before_008") else PASSED
    return runs, holds


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_the_frozen_cases(case):
    got = results(played(case["asset"], case["steps"], case["today"]))
    assert (got["T-15-02"], got["T-15-03"]) == expected_results(case)


def test_the_cases_with_a_result_of_their_own():
    expected = {c["id"]: expected_results(c) for c in CASES}
    assert {i for i, e in expected.items() if e[0] == MISSING and e[1] != MISSING} == {
        *("k03", "k05", "k16")
    }
    assert expected["k28"] == (MISSING, MISSING)
    assert expected["k09"] == (FAILED, FAILED)
    assert expected["k08"] == (FAILED, PASSED)


def test_every_failed_check_is_named_with_the_words_of_explain():
    for case in CASES:
        f = played(case["asset"], case["steps"], case["today"])
        failed = texts(f, "T-15-03", FAILED)
        checks = [
            c
            for c in evidence.explained(f)["validity_checks"]
            if not c["passed"] and c["name"] != "expiry"
        ]
        assert len(failed) == len(checks), case["id"]
        for text, check in zip(failed, checks):
            assert text.startswith(explain.failure(check)), case["id"]


# ---------------------------------------------------------------- the seven tests


def test_all_passed():
    f = facts()
    assert set(results(f).values()) == {PASSED}
    assert pack_of(f)["3_results"]["numbers"] == "7 passed"


def test_the_worst_reason_wins():
    def reason(result):
        return evidence.Reason(result, "", ())

    assert worst([reason(PASSED), reason(MISSING), reason(FAILED)]) == FAILED
    assert worst([reason(PASSED), reason(MISSING)]) == MISSING


@pytest.mark.parametrize(
    ("change", "text"),
    [
        (
            lambda f: {"inventory": replace(f.inventory, hosts=[])},
            "The asset is not in the inventory",
        ),
        (lambda f: {"cve": None}, "The CVE facts are not stored"),
        (
            lambda f: {"analyses": {1: {**f.analyses[1], "cpes": None}}},
            "The latest analysis names no affected software",
        ),
        (
            lambda f: {"analyses": {1: {**f.analyses[1], "cpes": ["cpe:gone"]}}},
            "The latest analysis names software that is not in the inventory entry any more: cpe:gone",
        ),
        (lambda f: {"last_run": None}, "There is no successful triage run"),
    ],
)
def test_t_15_01_names_what_is_absent(change, text):
    f = facts()
    f = replace(f, **change(f))
    assert texts(f, "T-15-01", MISSING) == [text]
    assert results(f)["T-15-01"] == MISSING
    pack = pack_of(f)  # every reason finds its evidence
    assert markdown(pack)


@pytest.mark.parametrize(
    ("age", "result", "words"),
    [
        (timedelta(hours=48), PASSED, "at most 48 hours before"),
        (timedelta(hours=48, microseconds=1), MISSING, "It is old"),
        (timedelta(hours=-1), PASSED, "after the time of the pack"),
    ],
)
def test_t_15_01_age_of_the_last_run(age, result, words):
    f = facts()
    f = replace(f, last_run={"id": 9, "window_end": f.at - age})
    assert results(f)["T-15-01"] == result
    assert words in texts(f, "T-15-01")[-1]


def test_accept_case_1_an_expired_acceptance():
    f = facts(today=date(2027, 3, 21))
    got = results(f)
    assert (got["T-15-02"], got["T-15-03"]) == (FAILED, PASSED)
    assert texts(f, "T-15-02", FAILED) == [
        "The end date has passed: valid until 2027-03-20, today 2027-03-21"
    ]


def test_t_15_02_shows_the_reason_for_no_control():
    step = {k: v for k, v in ACCEPT.items() if k != "control"}
    f = facts({**step, "no_control": "Only the line stops"})
    assert texts(f, "T-15-02", MISSING) == [
        "It names no compensating control. The reason given: Only the line stops"
    ]
    # failed wins, and both are named
    f = facts({**step, "no_control": "Only the line stops"}, today=date(2027, 4, 1))
    assert results(f)["T-15-02"] == FAILED
    assert [r.result for r in judge(f)["T-15-02"]] == [FAILED, MISSING]


def test_t_15_02_revoked_and_old():
    f = facts(ACCEPT, {"day": date(2027, 1, 20), "do": "revoke"})
    assert texts(f, "T-15-02") == ["The acceptance was revoked on 2027-01-20"]
    old = facts(
        {**{k: v for k, v in ACCEPT.items() if k != "control"}, "before_008": True}
    )
    assert texts(old, "T-15-02", MISSING) == [
        "Its compensating control is not recorded (decision from before migration 008)"
    ]
    assert texts(old, "T-15-03", MISSING) == [
        "Never stored, so not checked: software, compensating control, login (decision from before migration 008)"
    ]


def test_an_old_decision_with_a_failed_check_is_failed():
    old = {k: v for k, v in ACCEPT.items() if k != "control"} | {"before_008": True}
    f = facts(old, {"day": date(2027, 1, 20), "do": "changed", "score": 9.9})
    assert results(f)["T-15-03"] == FAILED
    assert [r.result for r in judge(f)["T-15-03"]].count(MISSING) == 1


def test_host_facts_changed_is_never_called_worse():
    asset = {"compensating_controls": []}
    f = facts(ACCEPT, {"day": date(2027, 1, 20), "do": "changed", "asset": asset})
    assert texts(f, "T-15-03", FAILED) == [
        "host facts changed (changed since the decision)",
        "compensating control removed (no longer listed for the asset)",
    ]


@pytest.mark.parametrize(
    ("lost", "text"),
    [
        (
            "host_hash",
            "host facts changed (the decision stored no asset facts to compare with)",
        ),
        ("final_priority", "accepted priority not recorded"),
        ("software", "accepted software not recorded"),
        ("kev", "accepted KEV not recorded"),
    ],
)
def test_a_fact_that_should_have_been_stored_is_failed(lost, text):
    f = facts({**ACCEPT, "lost": [lost]})
    assert texts(f, "T-15-03", FAILED) == [text]
    assert markdown(pack_of(f))


def test_a_basis_without_a_score_is_failed():
    f = facts()
    del f.decision["rationale"]["basis"]["cvss"]
    f = replace(f, state={**f.state, "cvss": None})
    assert texts(f, "T-15-03", FAILED) == ["accepted CVSS not recorded"]


def test_a_finding_that_is_not_open():
    f = facts(ACCEPT, {"day": date(2027, 1, 28), "do": "retired"})
    got = results(f)
    assert (got["T-15-02"], got["T-15-03"]) == (NOT_APPLICABLE, NOT_APPLICABLE)
    assert got["T-15-01"] == got["T-03-02"] == got["T-07-01"] == PASSED
    pack = pack_of(f)
    assert pack["3_results"]["numbers"] == "5 passed, 2 not applicable"
    assert markdown(pack).split("\n")[2] == "**This finding is not open any more.**"


def test_an_open_finding_without_a_decision_is_missing_not_failed():
    f = replace(facts(ACCEPT), signatures=None)
    nothing = replace(f.ledger, records=[], source={}, existing=set())
    f = replace(f, decision=None, history={**f.history, "events": []}, ledger=nothing)
    assert results(f) == {
        "T-15-01": PASSED,
        "T-15-02": MISSING,
        "T-15-03": MISSING,
        "T-03-01": MISSING,
        "T-03-02": NOT_APPLICABLE,
        "T-07-01": MISSING,
        "T-07-02": PASSED,
    }
    pack = pack_of(f)
    assert pack["3_results"]["numbers"] == "2 passed, 4 missing, 1 not applicable"
    places = {e["source"]: e for e in pack["7_evidence"]}
    assert places["cve.current_decisions"]["status"] == "nothing found"
    assert places["cve.current_decisions"]["sha256"] is None
    assert "No risk decision is recorded for this finding." in markdown(pack)


# ---------------------------------------------------------------- ledger and ledger checkpoints


def test_t_03_01_signatures():
    f = facts(ACCEPT, {"day": date(2027, 1, 20), "do": "revoke"})
    first = signed(f.ledger, 1)
    for signatures, result, text in (
        (signed(f.ledger, 1, 2), PASSED, None),
        (None, MISSING, "The signatures of the ledger checkpoints were not checked"),
        (
            evidence.Signatures(True, {}),
            MISSING,
            "There is no signed ledger checkpoint yet",
        ),
        (
            first,
            MISSING,
            (
                "No signed ledger checkpoint covers record #2 yet, the newest one of this finding. "
                "The newest ledger checkpoint is for record #1"
            ),
        ),
        (
            evidence.Signatures(False, first.checkpoints),
            FAILED,
            "At least one signed ledger checkpoint has no valid signature",
        ),
        (
            evidence.Signatures(True, {2: "0" * 64}),
            FAILED,
            "record #2 is not the one of its signed checkpoint",
        ),
        (
            evidence.Signatures(True, {3: "0" * 64}),
            FAILED,
            "record #3 of a signed checkpoint is gone",
        ),
    ):
        g = replace(f, signatures=signatures)
        assert results(g)["T-03-01"] == result
        assert text is None or text in texts(g, "T-03-01", result)
        assert markdown(pack_of(g))


def other_finding(f):
    """A record of another asset after those of this one."""
    text = event_text(f, f.history["events"][0], id=90, host_id="hmi-01")
    rows = [(r.event_id, r.content, r.recorded_at) for r in f.ledger.records]
    records = chain([*rows, (90, text, rows[-1][2])])
    return replace(
        f.ledger,
        records=records,
        source={**f.ledger.source, 90: text},
        existing={*f.ledger.existing, 90},
    )


def test_a_fault_in_another_finding():
    f = facts()
    s = other_finding(f)
    f = replace(f, ledger=s, signatures=signed(s))
    assert set(results(f).values()) == {PASSED}
    changed = replace(s, source={**s.source, 90: s.source[90] + " "})
    f = replace(f, ledger=changed)
    assert texts(f, "T-03-01", FAILED) == ["event #90 is not what record #2 says"]
    assert results(f)["T-03-02"] == results(f)["T-07-01"] == PASSED


def test_a_fault_of_the_ledger_points_to_where_it_was_seen():
    f = facts()
    off = ("finding_events", "finding_events_ledger")
    s = replace(f.ledger, source={}, existing=set(), triggers_off=[off])
    f = replace(f, ledger=s, signatures=evidence.Signatures(True, {1: "0" * 64}))
    failed = [r for r in judge(f)["T-03-01"] if r.result == FAILED]
    assert [r.sources for r in failed] == [
        ("cve.decision_ledger", "cve.ledger_source"),
        ("cve.decision_ledger", "pg_catalog.pg_trigger"),
        ("cve.decision_ledger", "signed ledger checkpoints"),
    ]


def test_valid_checkpoints_and_a_finding_without_records():
    f = facts()
    s = other_finding(f)
    only = replace(
        s, records=chain([(90, s.source[90], "t")]), source={90: s.source[90]}
    )
    f = replace(
        f,
        ledger=replace(only, existing={90}),
        decision=None,
        history={**f.history, "events": []},
    )
    f = replace(f, signatures=signed(f.ledger))
    assert results(f)["T-03-01"] == PASSED
    assert results(f)["T-03-02"] == NOT_APPLICABLE


def test_a_changed_decision():
    def change(events):
        events[0]["valid_until"] = date(2028, 1, 1)

    got = results(with_events(facts(), change))
    assert (got["T-03-01"], got["T-03-02"], got["T-07-01"]) == (FAILED, FAILED, PASSED)


@pytest.mark.parametrize("how", ["deleted", "approval"])
def test_a_removed_decision(how):
    def change(events):
        if how == "deleted":
            events.clear()
        else:
            events[0]["reason"] = "analysis_approved"
            events[0]["rationale"] = {"analysis_id": 1}

    f = with_events(facts(), change)
    f = replace(f, decision=None)
    got = results(f)
    assert got["T-15-02"] == got["T-15-03"] == MISSING
    assert got["T-03-01"] == got["T-03-02"] == got["T-07-01"] == FAILED
    assert markdown(pack_of(f))


def test_a_decision_without_a_record():
    f = facts()
    f = replace(f, ledger=replace(f.ledger, records=[]))
    assert texts(f, "T-03-02") == ["event #1 has no record"]
    # a view that hides the event does not help
    f = replace(f, ledger=replace(f.ledger, source={}))
    assert texts(f, "T-03-02") == ["event #1 has no record"]


def test_a_decision_gone_with_its_record_leaves_its_state_events():
    f = facts(
        ACCEPT,
        {"day": date(2027, 1, 20), "do": "retired"},
        {"day": date(2027, 1, 21), "do": "reopened"},
    )
    states = [e for e in f.history["events"] if e["event"] != "decision"]
    s = replace(f.ledger, records=f.ledger.records[1:], source={}, existing={2, 3})
    f = replace(f, ledger=s, decision=None, history={**f.history, "events": states})
    assert texts(f, "T-03-02") == [
        "The ledger has records of this finding, but the risk decision they belong to is gone"
    ]


def test_without_a_readable_ledger():
    f = replace(facts(), ledger=None)
    got = results(f)
    assert got["T-03-01"] == got["T-03-02"] == got["T-07-01"] == MISSING
    assert got["T-15-02"] == got["T-15-03"] == got["T-07-02"] == PASSED
    f.history["events"][0]["recorded_by"] = "agent_ops"
    assert results(f)["T-07-01"] == FAILED
    f = replace(f, signatures=evidence.Signatures(False, {}))
    assert results(f)["T-03-01"] == FAILED
    places = {e["source"]: e["status"] for e in pack_of(f)["7_evidence"]}
    assert places["cve.decision_ledger"] == "could not be read"


def test_t_07_01_logins():
    f = facts(ACCEPT, {"day": date(2027, 1, 20), "do": "revoke"})
    first, second = f.history["events"]
    first["recorded_by"] = None
    assert results(f)["T-07-01"] == MISSING
    assert texts(f, "T-07-01", MISSING) == [
        "Decision #1 (risk_accepted): its login was never stored (from before migration 008)"
    ]
    second["recorded_by"] = "cve_agent"
    assert results(f)["T-07-01"] == FAILED
    assert texts(f, "T-07-01", FAILED) == [
        "Decision #2 (acceptance_revoked) was written with another login: cve_agent"
    ]


def test_t_07_02_rights_and_triggers():
    append, truncate = evidence.EVENT_TRIGGERS
    f = facts()
    bad = ["DELETE on cve.runs", trigger_problem(*append)]
    g = replace(f, rights=(LOGIN, bad), triggers_off=[append, truncate])
    assert texts(g, "T-07-02") == [
        "Login cve_agent: DELETE on cve.runs",
        "trigger finding_events_append_only on cve.finding_events missing or disabled",
        "trigger finding_events_no_truncate on cve.finding_events missing or disabled",
    ]
    # the trigger that writes the ledger belongs to T-03-01
    g = replace(f, triggers_off=[("finding_events", "finding_events_ledger")])
    assert results(g)["T-07-02"] == PASSED
    assert results(replace(f, rights=None))["T-07-02"] == MISSING
    assert results(replace(f, triggers_off=None))["T-07-02"] == MISSING
    assert results(replace(f, rights=None, triggers_off=[truncate]))["T-07-02"] == (
        FAILED
    )


# ---------------------------------------------------------------- the pack


def test_sections_and_evidence():
    f = sample_evidence.sample()
    pack = pack_of(f)
    assert (
        list(pack)
        == sorted(pack)
        == [
            *("1_head", "2_answer", "3_results", "4_missing", "5_decision"),
            *("6_requirements", "7_evidence", "8_limits"),
        ]
    )
    assert pack["3_results"]["numbers"] == "5 passed, 1 failed, 1 missing"
    ids = [e["id"] for e in pack["7_evidence"]]
    assert ids == [f"E{n}" for n in range(1, len(ids) + 1)]
    tests = [t for c in pack["3_results"]["controls"] for t in c["tests"]]
    reasons = [(t["id"], r) for t in tests for r in t["reasons"]]
    assert all(r["evidence"] and set(r["evidence"]) <= set(ids) for _, r in reasons)
    assert pack["4_missing"] == [
        {"test": t, **r} for t, r in reasons if r["result"] in (FAILED, MISSING)
    ]
    assert len(pack["4_missing"]) == 2
    assert pack["1_head"]["register"] == {
        "version": 2,
        "sha256": hashlib.sha256(REGISTER).hexdigest(),
    }
    by_source = {e["source"]: e for e in pack["7_evidence"]}
    record = f.ledger.records[0]
    assert by_source["ledger record #1"]["sha256"] == (
        hashlib.sha256(record.content.encode()).hexdigest()
    )
    assert by_source["inventory#fw-ot-01"]["sha256"] == f.inventory.sha256
    headings = [x for x in markdown(pack).split("\n") if x.startswith("## ")]
    assert headings == [
        *("## Answer", "## Results", "## What is missing", "## The decision"),
        *("## Requirements", "## Evidence", "## Limits"),
    ]


def test_every_requirement_of_the_register_is_in_the_pack():
    register = yaml.safe_load(REGISTER)
    for control, shown in zip(
        register["controls"], pack_of(facts())["6_requirements"], strict=True
    ):
        assert shown["gap"] == control["gap"] and shown["goal"] == control["goal"]
        for want, got in zip(control["references"], shown["references"], strict=True):
            for key in ("ref", "relation", "basis", "why", "gap"):
                assert got[key] == want[key]
            assert register["editions"][want["edition"]]["edition"] in got["edition"]


def test_no_score_no_claim_no_path():
    for f in (sample_evidence.sample(), replace(facts(), ledger=None, rights=None)):
        pack = pack_of(f)
        text = evidence.as_json(pack).decode() + markdown(pack)
        assert not FORBIDDEN.search(text)
        assert str(Path.home()) not in text and ".yaml" not in text
    assert evidence.LIMITS[0] in pack["8_limits"]
    assert any(
        x.startswith("T-07-02: This tests the database.") for x in pack["8_limits"]
    )


# ---------------------------------------------------------------- free text

EVIL = (
    "ok\n# Heading\n\n- `E99` cve.finding_events#99\r\n[click](https://evil.example) www.evil.example "
    "<b>x</b> [src: fake] \u2028## two &amp; `E1` **x** \u202e \x1b[1m ~~y~~ | HTTP://EVIL.example WWW.EVIL.example"
)
EVIL_INERT = (
    r"ok \# Heading - \`E99\` cve.finding\_events\#99 \[click\](https\://evil.example) www\.evil.example "
    r"\<b\>x\</b\> \[src: fake\] \#\# two \&amp; \`E1\` \*\*x\*\* " + "\ufffd \ufffd"
    r"\[1m \~\~y\~\~ \| HTTP\://EVIL.example WWW\.EVIL.example"
)


def test_free_text_is_inert_in_markdown_and_whole_in_json():
    more = {"risk": EVIL, "options": [EVIL], "note": EVIL, "control": EVIL}
    clean, evil = (
        facts(more=dict.fromkeys(more, "x") | {"options": ["x"]}),
        facts(more=more),
    )
    evil.decision["actor"] = evil.history["events"][0]["actor"] = EVIL
    pack = json.loads(evidence.as_json(pack_of(evil)))
    values = [x["value"] for x in pack["5_decision"]["facts"]]
    assert values.count(EVIL) == 5
    page, before = markdown(pack), markdown(pack_of(clean))
    assert evidence.safe(EVIL) == EVIL_INERT
    assert page.count(EVIL_INERT) >= 5
    # no new line, heading, link, HTML or evidence
    assert len(page.splitlines()) == len(before.splitlines())
    for shape in (r"^#+ .*$", r"^- `E\d+` [^:]*", r"^#"):
        assert re.findall(shape, page, re.MULTILINE) == re.findall(
            shape, before, re.MULTILINE
        )
    assert not re.search(r"(?<!\\)(://|<|\]\()|www\.", page, re.IGNORECASE)


def test_every_value_of_the_json_is_escaped():
    """C8: `render` can't know what was free text, so a changed JSON gives no markup either."""

    def poison(v):
        if isinstance(v, dict):
            return {k: poison(x) for k, x in v.items()}
        if isinstance(v, list):
            return [poison(x) for x in v]
        keep = isinstance(v, str) and re.fullmatch(r"E\d+|evidence-v1|found", v)
        return v if keep or v is None or isinstance(v, bool) else f"{v}\n# <b>"

    page = markdown(poison(pack_of(sample_evidence.sample())))
    headings = [x for x in page.splitlines() if x.startswith("#")]
    assert len(headings) == len(
        [x for x in sample_evidence.sample_markdown().splitlines() if x[:1] == "#"]
    )
    assert "<" not in page.replace("\\<", "")


# ---------------------------------------------------------------- the commands


@pytest.fixture
def command(capsysbinary, monkeypatch):
    """Runs the command: exit code, stdout, stderr."""

    def run(*argv, stdin=b""):
        capsysbinary.readouterr()
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin)))
        try:
            code = evidence.main(list(argv))
        except SystemExit as exc:
            code = exc.code
        out = capsysbinary.readouterr()
        return code, out.out, out.err.decode()

    return run


def test_render_names_the_hash_of_its_json(command):
    data = sample_evidence.sample_json()
    code, out, err = command("render", stdin=data)
    assert (code, err) == (0, "")
    assert out.decode() == sample_evidence.sample_markdown()
    last = out.decode().splitlines()[-1]
    assert last.endswith(hashlib.sha256(data).hexdigest())


@pytest.mark.parametrize(
    "data",
    [b"", b"SECRET", b"{}", b"[1]", b"\xff", b'{"1_head": {"format": "evidence-v2"}}'],
)
def test_render_with_wrong_input(command, data):
    line = "refusing: the input is no evidence pack of the format evidence-v1\n"
    assert command("render", stdin=data) == (2, b"", line)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"signatures fine\n",
        b"signatures valid\n1 SECRET\n",
        b"signatures valid\n01 " + b"0" * 64 + b"\n",
        b"signatures valid\r\n",
        b"1 " + b"0" * 64 + b"\n",
        b"\xff",
    ],
)
def test_strange_checkpoints(command, data):
    line = "refusing: the input is not what ops/ledger-check.sh --list prints\n"
    argv = ("pack", CVE, ASSET, "--checkpoints", "-")
    assert command(*argv, stdin=data) == (2, b"", line)


def test_read_signatures():
    h = "ab" * 32
    read = evidence.read_signatures
    assert read(b"signatures valid\n") == evidence.Signatures(True, {})
    assert read(f"signatures broken\n3 {h}\n14 {h}\n".encode()) == (
        evidence.Signatures(False, {3: h, 14: h})
    )


@pytest.mark.parametrize("at", ["2027-01-12", "2027-01-12T08:00:00", "SECRET", ""])
def test_a_time_without_a_zone(command, at):
    code, out, err = command("pack", CVE, ASSET, "--at", at)
    assert (code, out, err.count("\n")) == (2, b"", 1)
    assert err.startswith("refusing: --at must be an ISO time") and "SECRET" not in err


def test_the_time_is_rounded_down_and_in_utc():
    at = evidence.read_at("2027-01-12T10:00:00.999+02:00")
    assert at == datetime(2027, 1, 12, 8, tzinfo=UTC)
    assert evidence.utc(at) == "2027-01-12T08:00:00Z"
    now = evidence.read_at(None)
    assert now.microsecond == 0 and now.tzinfo is UTC


def test_wrong_calls_and_python_errors_are_one_line(command, monkeypatch):
    for argv in (("pack", CVE), ("pack", CVE, ASSET, "--checkpoints", "x"), ("no",)):
        code, out, err = command(*argv)
        assert (code, out, err.count("\n")) == (2, b"", 1)
    monkeypatch.setenv("CVE_INVENTORY", "/SECRET/none.yaml")
    assert command("pack", CVE, ASSET) == (
        2,
        b"",
        "refusing: the inventory file could not be read (FileNotFoundError)\n",
    )
    monkeypatch.setenv("CVE_INVENTORY", str(PLANT))
    monkeypatch.setattr(ledger, "agent_connection", lambda: 1 / 0)
    assert command("pack", CVE, ASSET) == (
        2,
        b"",
        "refusing: the evidence pack failed (ZeroDivisionError)\n",
    )


# ---------------------------------------------------------------- the sample


def test_the_sample_in_the_docs_is_what_the_code_writes():
    """If this fails, see tests/sample_evidence.py for the command that writes it again."""
    sample = (DOCS / "sample-evidence-pack.md").read_text("utf-8")
    assert sample == sample_evidence.sample_markdown()
    assert sample_evidence.sample_json() == sample_evidence.sample_json()


def test_the_login_of_the_risk_owner_is_the_one_of_the_database():
    assert sample_evidence.sample().history["events"][0]["recorded_by"] == RISK_OWNER
