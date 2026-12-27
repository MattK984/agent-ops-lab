"""Explain tool and acceptance status (PROJ-8).

`acceptance_status` is tested as a pure function; `explain.main` with an injected MemoryStore and
the fixture estate after a first daily run with a model cap of 2 (see test_decide).
"""

import json
import re
from datetime import UTC, date, datetime, timedelta
from typing import ClassVar

import fixtures as fx
import pytest
from test_checkpoint_b import FakeAssessor, go
from test_deferred import backlog_pass
from test_reconcile import day, drop_host, inventory, set_fact

from cve_triage import decide, explain
from cve_triage.db import MemoryStore
from cve_triage.normalize import normalize

TODAY = datetime.now(UTC).date()
TOMCAT = ("CVE-2026-1001", "web-ob-01")
DC = ("CVE-2026-1008", "dc-ad-01")
NVD = "https://nvd.nist.gov/vuln/detail/CVE-2026-1001"
KEV = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

# ---------------------------------------------------------------- acceptance_status (pure)

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
D = date(2026, 12, 31)


def decision(reason="risk_accepted", until=D, **basis):
    return {
        "id": 10,
        "reason": reason,
        "valid_until": until if reason == "risk_accepted" else None,
        "created_at": T0,
        "actor": "demo: risk owner",
        "rationale": {
            "basis": {
                "analysis_id": 5,
                "final_priority": "P2",
                "cvss": 7.5,
                "kev": False,
                "host_hash": "aaaa",
                **basis,
            }
        },
    }


def now(**over):
    return {
        "cve_id": "CVE-2026-1001",
        "kev": False,
        "cvss": 7.5,
        "host_hash": "aaaa",
        "host_source": "inv.yaml#web-ob-01",
        "analyses": [
            {"id": 5, "created_at": T0 - timedelta(hours=1), "final_priority": "P2"}
        ],
        "events": [],
        **over,
    }


def failed(checks):
    return [c["name"] for c in checks if not c["passed"]]


def test_status_none_without_decision():
    assert explain.acceptance_status(None, now(), D) == ("none", [])


def test_status_revoked():
    assert explain.acceptance_status(decision("acceptance_revoked"), now(), D) == (
        "revoked",
        [],
    )


def test_status_valid_through_the_end_date():
    for today in (D - timedelta(days=30), D):
        status, checks = explain.acceptance_status(decision(), now(), today)
        assert status == "valid" and failed(checks) == []
    assert [c["name"] for c in checks] == [
        "expiry",
        "kev",
        "cvss",
        "priority",
        "host",
        "reopened",
    ]
    assert all(c["source"] for c in checks)


def test_status_expired():
    status, checks = explain.acceptance_status(decision(), now(), D + timedelta(days=1))
    assert status == "expired" and failed(checks) == ["expiry"]
    assert checks[0]["source"] == "cve.finding_events#10"


def test_invalidated_kev_added():
    status, checks = explain.acceptance_status(decision(), now(kev=True), D)
    assert status == "invalidated" and failed(checks) == ["kev"]
    assert checks[1]["source"] == KEV


def test_kev_already_known_is_not_a_change():
    status, _ = explain.acceptance_status(decision(kev=True), now(kev=True), D)
    assert status == "valid"


def test_invalidated_cvss_higher():
    status, checks = explain.acceptance_status(decision(), now(cvss=8.1), D)
    assert status == "invalidated" and failed(checks) == ["cvss"]
    assert checks[2]["source"] == NVD
    assert explain.acceptance_status(decision(), now(cvss=5.0), D)[0] == "valid"


def test_invalidated_later_analysis_with_higher_priority():
    later = {"id": 7, "created_at": T0 + timedelta(hours=1), "final_priority": "P1"}
    status, checks = explain.acceptance_status(
        decision(), now(analyses=[*now()["analyses"], later]), D
    )
    assert status == "invalidated" and failed(checks) == ["priority"]
    assert checks[3]["source"] == "cve.analyses#7"


def test_priority_same_or_lower_or_before_the_decision_is_fine():
    analyses = [
        {
            "id": 4,
            "created_at": T0 - timedelta(hours=2),
            "final_priority": "P1",
        },  # before
        {"id": 7, "created_at": T0 + timedelta(hours=1), "final_priority": "P2"},
        {"id": 8, "created_at": T0 + timedelta(hours=2), "final_priority": "P4"},
    ]
    status, checks = explain.acceptance_status(decision(), now(analyses=analyses), D)
    assert status == "valid" and checks[3]["source"] == "cve.analyses#8"


def test_invalidated_host_facts_changed():
    status, checks = explain.acceptance_status(decision(), now(host_hash="bbbb"), D)
    assert status == "invalidated" and failed(checks) == ["host"]
    assert checks[4]["source"] == "inv.yaml#web-ob-01"
    status, checks = explain.acceptance_status(decision(), now(host_hash=None), D)
    assert status == "invalidated" and checks[4]["value"] == "host not in the inventory"


def test_invalidated_reopened_after_the_decision():
    events = [
        {"id": 3, "event": "reopened", "created_at": T0 - timedelta(days=1)},
        {"id": 10, "event": "decision", "created_at": T0},
    ]
    assert explain.acceptance_status(decision(), now(events=events), D)[0] == "valid"
    events.append({"id": 12, "event": "reopened", "created_at": T0 + timedelta(days=1)})
    status, checks = explain.acceptance_status(decision(), now(events=events), D)
    assert status == "invalidated" and failed(checks) == ["reopened"]
    assert checks[5]["source"] == "cve.finding_events#12"


def test_expired_and_invalidated_is_expired_with_all_failed_checks():
    status, checks = explain.acceptance_status(
        decision(), now(kev=True, cvss=9.0), D + timedelta(days=1)
    )
    assert status == "expired" and failed(checks) == ["expiry", "kev", "cvss"]


# ---------------------------------------------------------------- explain CLI


@pytest.fixture
def world(tmp_path):
    store, inv = MemoryStore(), inventory(tmp_path)
    go(store, inv, fx.ALL, FakeAssessor(), cap=2)
    return store, inv


def accept(
    store, inv, pair=TOMCAT, until=None, synthetic=True, by="demo: risk owner", **kw
):
    argv = [
        "accept",
        "--cve",
        pair[0],
        "--host",
        pair[1],
        "--by",
        by,
        "--until",
        (until or TODAY + timedelta(days=90)).isoformat(),
        "--risk",
        kw.get("risk", "Request smuggling behind the WAF."),
        *(
            ["--no-control", kw["no_control"]]
            if "no_control" in kw
            else ["--control", "1"]
        ),
        "--option",
        "Patch now",
        "--option",
        "Wait for the window",
    ] + (["--synthetic"] if synthetic else [])
    assert decide.main(argv, store=store, inventory=inv) == 0


def revoke(store, inv, pair=TOMCAT):
    argv = [
        "revoke",
        "--cve",
        pair[0],
        "--host",
        pair[1],
        "--by",
        "demo: ciso",
        "--note",
        "Done.",
    ]
    assert decide.main(argv, store=store, inventory=inv) == 0


def explain_md(capsys, store, inv, pair=TOMCAT, *extra):
    capsys.readouterr()  # drop what earlier commands printed
    rc = explain.main([*pair, *extra], store=store, inventory=inv)
    return rc, capsys.readouterr().out


def explain_json(capsys, store, inv, pair=TOMCAT, *extra):
    rc, out = explain_md(capsys, store, inv, pair, "--json", *extra)
    return rc, json.loads(out)


def answer_line(md):
    return next(line for line in md.splitlines() if line.startswith("**Answer:**"))


def test_answer_no_decision(world, capsys):
    store, inv = world
    rc, md = explain_md(capsys, store, inv)
    assert rc == 0
    assert answer_line(md) == (
        "**Answer:** Open: no recorded decision; still affected, latest priority P1, "
        "deferred: no [src: cve.analyses#1]"
    )


def test_answer_valid(world, capsys):
    store, inv = world
    accept(store, inv)
    rc, md = explain_md(capsys, store, inv)
    until = (TODAY + timedelta(days=90)).isoformat()
    assert rc == 0 and answer_line(md) == (
        f"**Answer:** Open: risk accepted by demo: risk owner until {until} (valid) "
        "[src: cve.finding_events#1]"
    )


def test_answer_expired(world, capsys):
    store, inv = world
    accept(store, inv, until=TODAY - timedelta(days=3))
    _, md = explain_md(capsys, store, inv)
    assert answer_line(md) == (
        f"**Answer:** Open: acceptance expired on {(TODAY - timedelta(days=3)).isoformat()} "
        "[src: cve.finding_events#1]"
    )


def test_answer_invalidated_kev_added_and_host_changed(world, capsys, tmp_path):
    store, inv = world
    accept(store, inv)
    kev = fx.cve("CVE-2026-1001", *fx.TOMCAT["configurations"], kev="2026-12-01")
    store.cves["CVE-2026-1001"] = (normalize(kev), kev)  # KEV listed after the decision
    moved = inventory(
        tmp_path, set_fact("web-ob-01", zone="internet"), name="moved.yaml"
    )
    _, md = explain_md(capsys, store, moved)
    assert answer_line(md) == (
        "**Answer:** Open: acceptance no longer valid (KEV added, host facts changed) "
        "[src: cve.finding_events#1]"
    )
    assert "- KEV: FAILED (at decision not in KEV, now in KEV) [src: " + KEV + "]" in md
    assert (
        f"- Host facts: FAILED (changed since the decision) [src: {moved.path}#web-ob-01]"
        in md
    )


def test_answer_invalidated_priority_raised_by_a_later_analysis(world, capsys):
    store, inv = world
    accept(store, inv, pair=DC)  # deferred: rule floor
    _, before = explain_json(capsys, store, inv, DC)
    assert before["acceptance_status"] == "valid"
    backlog_pass(store, inv, FakeAssessor(lambda c: {"priority": "P1"}), cap=3)
    _, after = explain_json(capsys, store, inv, DC)
    assert (
        after["answer"]["text"] == "Open: acceptance no longer valid (priority raised)"
    )
    prio = next(c for c in after["validity_checks"] if c["name"] == "priority")
    assert prio["value"].endswith("later analysis P1") and not prio["passed"]


def test_answer_invalidated_reopened_after_the_decision(world, capsys, tmp_path):
    store, inv = world
    accept(store, inv)
    day(store, inventory(tmp_path, drop_host("web-ob-01"), name="gone.yaml"))
    day(store, inv)  # the host is back: reopened and assessed again
    _, r = explain_json(capsys, store, inv)
    assert r["status"] == "open"
    assert (
        r["answer"]["text"]
        == "Open: acceptance no longer valid (reopened after the decision)"
    )


def test_answer_revoked(world, capsys):
    store, inv = world
    accept(store, inv)
    revoke(store, inv)
    _, md = explain_md(capsys, store, inv)
    assert answer_line(md) == (
        f"**Answer:** Open: acceptance revoked by demo: ciso on {TODAY.isoformat()} "
        "[src: cve.finding_events#2]"
    )
    assert "Not evaluated: acceptance status revoked." in md


def test_answer_retired_with_decision_history(world, capsys, tmp_path):
    store, inv = world
    accept(store, inv)
    gone = inventory(tmp_path, drop_host("web-ob-01"), name="gone.yaml")
    day(store, gone)
    rc, md = explain_md(capsys, store, gone)
    assert rc == 0
    assert answer_line(md) == (
        f"**Answer:** Not open: retired on {TODAY.isoformat()} (host_removed) "
        "[src: cve.finding_events#2]"
    )
    assert "Not evaluated: the pair is not open." in md
    assert "- Decision: risk_accepted [src: cve.finding_events#1]" in md
    _, r = explain_json(capsys, store, gone)
    assert r["acceptance_status"] is None and r["validity_checks"] == []
    assert [h["kind"] for h in r["history"]] == ["analysis", "decision", "retired"]
    assert r["host_context"] == [
        {
            "name": "Host",
            "value": "not in the inventory",
            "source": f"{gone.path}#web-ob-01",
        }
    ]


def test_unknown_pair_exits_1(world, capsys):
    store, inv = world
    rc, md = explain_md(capsys, store, inv, ("CVE-2026-9999", "web-ob-01"))
    assert rc == 1 and answer_line(md).startswith("**Answer:** Unknown pair")
    rc, r = explain_json(capsys, store, inv, ("CVE-2026-1001", "nope"))
    assert rc == 1 and r["answer"]["text"] == "Unknown pair"


def test_every_markdown_fact_line_has_a_source(world, capsys, tmp_path):
    store, inv = world
    accept(store, inv)
    day(store, inv)
    _, md = explain_md(capsys, store, inv)
    facts = [line for line in md.splitlines() if line.startswith(("- ", "**Answer:**"))]
    assert (
        len(facts) == 1 + 8 + 10 + 9 + 8 + 2 + 5
    )  # answer, state, decision, facts at the decision, checks, history, host
    for line in facts:
        assert re.search(r" \[src: [^\]\s][^\]]*\]$", line), line


def all_facts(r):
    yield r["answer"]
    yield from r["current_state"]
    yield from (r["decision"] or {}).get("facts", [])
    yield from r["facts_at_decision"]
    yield from r["validity_checks"]
    yield from r["history"]
    yield from r["host_context"]


def test_every_json_fact_has_a_source(world, capsys):
    store, inv = world
    accept(store, inv)
    _, r = explain_json(capsys, store, inv)
    facts = list(all_facts(r))
    assert len(facts) == 1 + 8 + 10 + 9 + 8 + 2 + 5
    assert all(isinstance(f["source"], str) and f["source"].strip() for f in facts)
    sources = {f["source"] for f in facts}
    assert {
        NVD,
        KEV,
        "cve.analyses#1",
        "cve.finding_events#1",
        f"{inv.path}#web-ob-01",
    } <= sources
    history = next(h for h in r["history"] if h["kind"] == "analysis")
    assert history["source"].startswith(
        "cve.analyses#1, cve.runs#1, "
    )  # + the trace when stored


def test_markdown_and_json_have_the_same_content(world, capsys):
    store, inv = world
    accept(store, inv)
    _, md = explain_md(capsys, store, inv)
    _, r = explain_json(capsys, store, inv)
    for f in r["current_state"] + r["decision"]["facts"] + r["host_context"]:
        assert f"- {f['name']}: {f['value']} [src: {f['source']}]" in md
    for f in r["facts_at_decision"]:  # printed inert
        assert f"- {f['name']}: {explain.plain(f['value'])} [src: {f['source']}]" in md


def test_history_is_oldest_first(world, capsys, tmp_path):
    store, inv = world
    accept(store, inv)
    day(store, inventory(tmp_path, drop_host("web-ob-01"), name="gone.yaml"))
    day(store, inv)
    revoke(store, inv)
    _, r = explain_json(capsys, store, inv)
    assert [h["kind"] for h in r["history"]] == [
        "analysis",
        "decision",
        "retired",
        "reopened",
        "analysis",
        "decision",
    ]
    dates = [h["date"] for h in r["history"]]
    assert dates == sorted(dates)
    assert r["history"][1]["actor"] == "demo: risk owner"
    assert r["history"][-1]["actor"] == "demo: ciso"


def test_synthetic_marker(world, capsys):
    store, inv = world
    accept(store, inv)
    accept(store, inv, pair=DC, synthetic=False)
    _, md = explain_md(capsys, store, inv)
    assert "(synthetic demo decision)" in md
    _, md = explain_md(capsys, store, inv, DC)
    assert "(synthetic demo decision)" not in md
    _, r = explain_json(capsys, store, inv, DC)
    assert r["decision"]["synthetic"] is False


def test_today_moves_only_the_expiry_result(world, capsys):
    store, inv = world
    accept(store, inv)
    until = TODAY + timedelta(days=90)
    _, before = explain_json(capsys, store, inv, TOMCAT, "--today", until.isoformat())
    later = (until + timedelta(days=1)).isoformat()
    _, after = explain_json(capsys, store, inv, TOMCAT, "--today", later)
    assert (before["acceptance_status"], after["acceptance_status"]) == (
        "valid",
        "expired",
    )
    assert after["answer"]["text"] == f"Open: acceptance expired on {until.isoformat()}"
    diff = [k for k in before if before[k] != after[k]]
    assert diff == ["today", "acceptance_status", "answer", "validity_checks"]
    changed = [
        c["name"]
        for b, c in zip(before["validity_checks"], after["validity_checks"])
        if b != c
    ]
    assert changed == ["expiry"]


class ReadOnly:
    """Wraps a store; any write fails the test."""

    WRITES: ClassVar[set[str]] = {
        "start_run",
        "save_cves",
        "save_matches",
        "finish_run",
        "save_analyses",
        "save_digest",
        "mark_digest_delivered",
        "save_finding_events",
        "save_decision",
    }

    def __init__(self, store):
        self.store = store
        self.reads = []

    def __getattr__(self, name):
        if name in self.WRITES:
            raise AssertionError(f"explain wrote: {name}")
        self.reads.append(name)
        return getattr(self.store, name)


def test_explain_never_writes(world, capsys):
    store, inv = world
    accept(store, inv)
    snapshot = json.dumps(
        [store.runs, store.analyses, store.finding_events, sorted(store.cves)],
        default=str,
        sort_keys=True,
    )
    ro = ReadOnly(store)
    for extra in ([], ["--json"]):
        assert explain.main([*TOMCAT, *extra], store=ro, inventory=inv) == 0
    assert explain.main(["CVE-2026-9999", "x"], store=ro, inventory=inv) == 1
    capsys.readouterr()
    assert set(ro.reads) == {"pair_state", "current_decision", "pair_history"}
    assert snapshot == json.dumps(
        [store.runs, store.analyses, store.finding_events, sorted(store.cves)],
        default=str,
        sort_keys=True,
    )


def test_decision_text_is_plain_text_in_markdown(world, capsys):
    store, inv = world
    evil = "ok\n## Injected heading\n- Fake: fact [src: nowhere] <script>x</script> **bold**"
    accept(store, inv, by="[owner](http://x) <b>", risk=evil)
    _, md = explain_md(capsys, store, inv)
    lines = md.splitlines()
    assert not any(line.startswith(("## Injected", "- Fake")) for line in lines)
    risk = next(line for line in lines if line.startswith("- Risk accepted:"))
    assert risk == (
        r"- Risk accepted: ok \#\# Injected heading - Fake: fact \[src: nowhere\] "
        r"\<script\>x\</script\> \*\*bold\*\* [src: cve.finding_events#1]"
    )
    assert r"risk accepted by \[owner\](http://x) \<b\> until" in answer_line(md)
    assert "<b>" not in md and "<script>" not in md
    _, r = explain_json(capsys, store, inv)  # JSON keeps the text exactly as stored
    by = next(f for f in r["decision"]["facts"] if f["name"] == "Accepted by")
    assert by["value"] == "[owner](http://x) <b>"
