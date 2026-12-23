"""Assets, findings and every row of the next-step table."""

from datetime import datetime

import pytest
from support import INVENTORY, NOW, access, advisory, fixture_findings, other, outcome

from doc_triage.dates import BERLIN
from doc_triage.decide import collect_facts, decide
from doc_triage.findings import Finding
from doc_triage.guard import FAILED, OFF, PASSED, REJECTED, Verdict
from doc_triage.inventory import match_assets
from doc_triage.model import Outcome

OK = Verdict(PASSED)
FULL = {
    "company": ("Acme", "q"),
    "person": ("Jana Beispiel", "q"),
    "purpose": ("Check", "q"),
    "start": ("2027-01-19T09:00", "q"),
    "end": ("2027-01-19T11:00", "q"),
    "path": ("plant_gateway", "q"),
}


def request(text="to plc-press-01", now=NOW, **change):
    answer = access("x", **{**FULL, **change})
    facts = collect_facts(text, outcome(answer), OK, INVENTORY, fixture_findings)
    return decide(facts, OK, now)


def test_other_is_manual_and_shows_no_assets():
    facts = collect_facts(
        "plc-press-01", outcome(other("x")), OK, INVENTORY, fixture_findings
    )
    assert facts.assets == []
    d = decide(facts, OK, NOW)
    assert (d.next_step, d.rule) == (
        "manual",
        "neither an advisory nor an access request",
    )


@pytest.mark.parametrize("result", [REJECTED, FAILED])
def test_rejected_or_failed_answer_is_manual(result):
    verdict = Verdict(result, ["x"])
    answer = (
        outcome(access("SECRET", **FULL))
        if result == REJECTED
        else Outcome(None, "x: y", False)
    )
    facts = collect_facts("plc-press-01", answer, verdict, INVENTORY, fixture_findings)
    assert (facts.doc_type, facts.summary, facts.fields) == (None, None, {})
    d = decide(facts, verdict, NOW)
    assert (d.next_step, d.rule) == ("manual", "model output rejected")


def test_model_off_is_other_and_manual():
    verdict = Verdict(OFF)
    facts = collect_facts("x", Outcome(None), verdict, INVENTORY, fixture_findings)
    assert facts.doc_type == "other"
    assert decide(facts, verdict, NOW).rule == "the model is switched off"


@pytest.mark.parametrize(
    ("text", "step"), [("FlowSense 200", "no_action"), ("SIMATIC WinCC", "ticket")]
)
def test_advisory_by_asset(text, step):
    facts = collect_facts(text, outcome(advisory("x")), OK, INVENTORY, fixture_findings)
    assert decide(facts, OK, NOW).next_step == step


def test_grant():
    assert request().next_step == "grant"
    assert request(permanent=("no", "q")).next_step == "grant"


def test_decline_comes_before_ask():
    d = request(permanent=("yes", "q"), person=None)
    assert (d.next_step, d.rule) == (
        "decline",
        "permanent access is never granted, only single sessions",
    )
    d = request(path=("other", "q"), start=None)
    assert d.next_step == "decline"
    assert d.problems == [
        "access is only possible through the plant's own remote access server"
    ]
    assert len(request(permanent=("yes", "q"), path=("other", "q")).problems) == 2


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"company": None}, "missing: the company that asks for access"),
        ({"person": None}, "missing: the name of the person who will connect"),
        ({"purpose": None}, "missing: the purpose of the access"),
        ({"start": None}, "missing: the start of the session, with date and time"),
        ({"end": None}, "missing: the end of the session, with date and time"),
        (
            {"text": "to the press"},
            "missing: the asset to connect to, by its name in our plant",
        ),
        (
            {"path": None},
            "not stated: that you connect through our remote access server",
        ),
        (
            {"path": ("not_stated", None)},
            "not stated: that you connect through our remote access server",
        ),
        (
            {"end": ("2027-01-19T17:01", "q")},
            "too long: a session can last at most 8 hours; please ask for single sessions",
        ),
        (
            {"now": datetime(2027, 1, 19, 9, 1, tzinfo=BERLIN)},
            "in the past: the start of the session",
        ),
    ],
)
def test_ask(change, problem):
    d = request(**change)
    assert (d.next_step, d.problems) == ("ask", [problem])


def test_limits_to_the_minute():
    assert (
        request(end=("2027-01-19T17:00", "q")).next_step == "grant"
    )  # exactly 8 hours
    assert request(end=("2027-01-19T17:01", "q")).next_step == "ask"
    assert request(now=datetime(2027, 1, 19, 9, 0, tzinfo=BERLIN)).next_step == "grant"
    assert request(now=datetime(2027, 1, 19, 9, 1, tzinfo=BERLIN)).next_step == "ask"


def test_eight_hours_are_real_time():
    """Clocks go forward on 2027-03-28 and back on 2027-10-31, both during the night."""

    def night(day_1, day_2, end):
        return request(
            start=(f"{day_1}T22:00", "q"), end=(f"{day_2}T{end}", "q")
        ).next_step

    assert (
        night("2027-03-27", "2027-03-28", "07:00") == "grant"
    )  # 9 on the clock, 8 real
    assert (
        night("2027-10-30", "2027-10-31", "05:00") == "grant"
    )  # 7 on the clock, 8 real
    assert night("2027-10-30", "2027-10-31", "06:00") == "ask"  # 8 on the clock, 9 real


# ---------------------------------------------------------------- assets


def matched(text):
    return [m.asset.id for m in match_assets(INVENTORY, text)]


@pytest.mark.parametrize(
    ("text", "assets"),
    [
        ("Access to PLC-Press-01, please", ["plc-press-01"]),
        ("plc-press-011 and xplc-press-01", []),
        ("SIMATIC\n   WinCC-Server", ["scada-01"]),
        ("for simatic winccoa", []),
        ("Kepware KEPServerEX", ["opc-gw-01"]),
        (
            "tia administrator 3",
            ["eng-ws-01"],
        ),  # product name of an application, no keyword
        ("Windows Server 2022", []),  # not an application, and no keyword
        ("Veeam Backup & Replication", ["bkp-01"]),
        ("hist-01 and mes-01", ["hist-01", "mes-01"]),
    ],
)
def test_asset_matching(text, assets):
    assert matched(text) == assets


def test_installed_version_is_that_of_the_matched_software():
    (m,) = match_assets(INVENTORY, "SIMATIC WinCC")
    assert m.installed == ("simatic wincc 7.5 sp2",)
    (m,) = match_assets(INVENTORY, "scada-01")
    assert m.installed == (
        "simatic wincc 7.5 sp2",
        "windows server 2022 10.0.20348.5870",
    )
    (m,) = match_assets(INVENTORY, "plc-press-01")  # without the hardware entry
    assert m.installed == ("simatic s7-1500 cpu 1518-4 pn/dp mfp firmware 3.1.0",)


# ---------------------------------------------------------------- findings

PAIR = ("CVE-2024-5535", "plc-press-01")


def found(rows):
    text = "simatic s7-1500, cve-2024-5535"
    return collect_facts(
        text, outcome(advisory("x")), OK, INVENTORY, lambda pairs: rows
    )


def test_finding_states():
    (f,) = found({PAIR: Finding("P2", "open", "Block it", "passed")}).findings
    assert (f.cve, f.asset, f.state, f.priority, f.action) == (
        *PAIR,
        "open",
        "P2",
        "Block it",
    )
    (f,) = found({PAIR: Finding("P2", "retired", "Block it", "passed")}).findings
    assert (f.state, f.priority, f.action) == ("retired", None, None)
    (f,) = found({}).findings
    assert (f.state, f.priority) == ("not_assessed", None)


@pytest.mark.parametrize(
    ("action", "guard_result"),
    [
        ("Bad advice", "rejected"),
        ("See https://x.test/a", "passed"),
        ("See evil.com/a", "corrected"),
    ],
)
def test_action_the_cve_agent_would_not_show(action, guard_result):
    (f,) = found({PAIR: Finding("P2", "open", action, guard_result)}).findings
    assert (f.priority, f.action) == ("P2", None)


def test_findings_not_checked():
    facts = found(None)
    assert (facts.findings_checked, facts.findings) == (False, [])
    assert facts.cves == ["CVE-2024-5535"]


# ---------------------------------------------------------------- a person needs a name (added after review)


@pytest.mark.parametrize(
    "person",
    [
        "One of our technicians",
        "Beispiel",
        "jana Beispiel",
        "Jana beispiel",
        "our Technician",
        "A 1",
        " ",
    ],
)
def test_a_role_or_group_is_a_missing_person(person):
    d = request(person=(person, "q"))
    assert (d.next_step, d.problems) == (
        "ask",
        ["missing: the name of the person who will connect"],
    )


@pytest.mark.parametrize(
    "person", ["Jana Beispiel", "Jana von Beispiel", "Özlem Ünal", "Jana  B."]
)
def test_a_name_is_a_person(person):
    assert request(person=(person, "q")).next_step == "grant"
