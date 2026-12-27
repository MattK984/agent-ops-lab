"""Risk-acceptance decisions (PROJ-8): the decide CLI and the "no side effects" guarantees.

Offline: `decide.main` with an injected MemoryStore and the fixture estate (as test_reconcile).
The store comes from a first daily run on the fixture estate with a model cap of 2: the model
assesses CVE-2026-1001 web-ob-01 (Tomcat, P1) and -1002 pay-gw-01 (KEV); -1005 fw-edge-01,
-1013 virt-vc-01 and -1008 dc-ad-01 are deferred (see test_deferred).
"""

import json
from datetime import UTC, datetime, timedelta

import fixtures as fx
import pytest
from test_checkpoint_b import FakeAssessor, go
from test_deferred import DEFERRED, backlog_pass, keys
from test_reconcile import day, drop_host, inventory, tomcat_past_fix

from cve_triage import decide, reconcile
from cve_triage.assess import host_facts, host_hash
from cve_triage.db import MemoryStore

TODAY = datetime.now(UTC).date()
TOMCAT = ("CVE-2026-1001", "web-ob-01")
DC = ("CVE-2026-1008", "dc-ad-01")


def ahead(days):
    return (TODAY + timedelta(days=days)).isoformat()


@pytest.fixture
def world(tmp_path):
    store, inv = MemoryStore(), inventory(tmp_path)
    go(store, inv, fx.ALL, FakeAssessor(), cap=2)
    return store, inv


def run(capsys, argv, store, inv):
    rc = decide.main(argv, store=store, inventory=inv)
    out = capsys.readouterr()
    return rc, out.out, out.err


def decisions(store):
    return [e for e in store.finding_events if e["event"] == "decision"]


def _argv(pair=TOMCAT, options=("Patch now", "Wait for the monthly window"), **over):
    """accept argv; `over` maps flag names (by, until, risk, note, control, no_control) to values
    (None drops it)."""
    flags = {
        "by": "demo: risk owner",
        "until": ahead(90),
        "risk": "Request smuggling behind the WAF until the next window.",
        "note": None,
        "control": "1",
        **over,
    }
    argv = ["accept", "--cve", pair[0], "--host", pair[1]]
    for k, v in flags.items():
        if v is not None:
            argv += [f"--{k.replace('_', '-')}", v]
    for o in options:
        argv += ["--option", o]
    return argv


# ---------------------------------------------------------------- accept


def test_accept_writes_one_decision_event_with_its_basis(world, capsys):
    store, inv = world
    before = len(store.finding_events)
    rc, out, err = run(capsys, _argv(note="Synthetic demo."), store, inv)
    assert (rc, err) == (0, "")
    assert len(store.finding_events) == before + 1
    e = store.finding_events[-1]
    assert out == f"{e['id']}\n"
    host = next(h for h in inv.hosts if h.id == "web-ob-01")
    assert {k: e[k] for k in ("run_id", "cve_id", "host_id", "event", "reason")} == {
        "run_id": None,
        "cve_id": "CVE-2026-1001",
        "host_id": "web-ob-01",
        "event": "decision",
        "reason": "risk_accepted",
    }
    assert e["actor"] == "demo: risk owner"
    assert e["valid_until"] == TODAY + timedelta(days=90)
    assert e["rationale"] == {
        "options": ["Patch now", "Wait for the monthly window"],
        "risk": "Request smuggling behind the WAF until the next window.",
        "note": "Synthetic demo.",
        "synthetic": False,
        "control": "WAF in blocking mode in front of the application",
        "no_control_reason": None,
        "basis": {
            "analysis_id": 1,
            "final_priority": "P1",
            "cvss": 9.8,
            "kev": False,
            "host_hash": host_hash(host_facts(host.meta)),
            "software": ["cpe:2.3:a:apache:tomcat:9.0.80:*:*:*:*:*:*:*"],
            "rule": {
                "version": "rules-v1",
                "priority": "P1",
                "reason": "CVSS 9.8 >= 9.0 on a internet-facing host "
                "(zone=dmz, criticality=critical)",
            },
            "guard_result": "passed",
            "model": "fake-model",
            "prompt_version": "assess-v4",
        },
    }
    assert store.current_decision(*TOMCAT)["id"] == e["id"]


def test_synthetic_flag_is_stored(world, capsys):
    store, inv = world
    assert run(capsys, _argv() + ["--synthetic"], store, inv)[0] == 0
    assert decisions(store)[-1]["rationale"]["synthetic"] is True


def test_text_is_stored_as_given(world, capsys):
    store, inv = world
    risk = "  Two lines\n# not a heading <b>x</b>  "
    assert run(capsys, _argv(risk=risk), store, inv)[0] == 0
    assert decisions(store)[-1]["rationale"]["risk"] == risk


@pytest.mark.parametrize(
    "over",
    [
        {"by": ""},
        {"by": "   "},
        {"by": "x" * 81},
        {"risk": ""},
        {"risk": "x" * 501},
        {"options": ()},
        {"options": ["a"] * 6},
        {"options": ["ok", "x" * 201]},
        {"options": ["ok", ""]},
        {"note": "x" * 501},
    ],
    ids=[
        "by-empty",
        "by-blank",
        "by-81",
        "risk-empty",
        "risk-501",
        "no-option",
        "six-options",
        "option-201",
        "option-empty",
        "note-501",
    ],
)
def test_each_limit_refuses_and_writes_nothing(world, capsys, over):
    store, inv = world
    before = list(store.finding_events)
    rc, out, err = run(capsys, _argv(**over), store, inv)
    assert rc == 2 and out == "" and err.startswith("refusing: ")
    assert store.finding_events == before


def test_limits_are_inclusive(world, capsys):
    store, inv = world
    argv = _argv(by="b" * 80, risk="r" * 500, note="n" * 500, options=["o" * 200] * 5)
    assert run(capsys, argv, store, inv)[0] == 0
    assert len(decisions(store)) == 1


def test_unknown_pair_is_refused(world, capsys):
    store, inv = world
    for pair in (("CVE-2026-9999", "web-ob-01"), ("CVE-2026-1001", "dc-ad-01")):
        rc, _, err = run(capsys, _argv(pair=pair), store, inv)
        assert rc == 2 and "is not a known pair" in err
    assert decisions(store) == []


def test_retired_pair_is_refused(world, capsys, tmp_path):
    """The host is still in the inventory: a missing host is refused before the pair is looked up."""
    store, _ = world
    patched = inventory(tmp_path, tomcat_past_fix, name="patched.yaml")
    day(store, patched)
    assert store.current_findings()[TOMCAT]["status"] == "retired"
    rc, _, err = run(capsys, _argv(), store, patched)
    assert rc == 2 and err == (
        "refusing: CVE-2026-1001 on web-ob-01 is not open (retired: not_affected)\n"
    )
    assert decisions(store) == []


@pytest.mark.parametrize("days", [0, -1, -30])
def test_until_not_after_today_is_refused(world, capsys, days):
    store, inv = world
    rc, _, err = run(capsys, _argv(until=ahead(days)), store, inv)
    assert rc == 2 and "is not after today" in err
    assert decisions(store) == []


def test_past_until_is_allowed_with_synthetic_and_warns(world, capsys):
    store, inv = world
    rc, out, err = run(capsys, _argv(until=ahead(-10)) + ["--synthetic"], store, inv)
    assert rc == 0 and out.strip().isdigit()
    assert err.startswith("warning: --until ") and "synthetic" in err
    e = decisions(store)[-1]
    assert e["valid_until"] == TODAY - timedelta(days=10)
    assert e["rationale"]["synthetic"] is True


def test_more_than_365_days_ahead_is_refused(world, capsys):
    store, inv = world
    for extra in ([], ["--synthetic"]):
        rc, _, err = run(capsys, _argv(until=ahead(366)) + extra, store, inv)
        assert rc == 2 and "more than 365 days ahead" in err
    assert decisions(store) == []
    assert run(capsys, _argv(until=ahead(365)), store, inv)[0] == 0


def test_bad_date_is_refused(world, capsys):
    store, inv = world
    rc, _, err = run(capsys, _argv(until="31.12.2027"), store, inv)
    assert rc == 2 and "is not a date" in err


def test_dry_run_prints_the_row_and_writes_nothing(world, capsys):
    store, inv = world
    before = list(store.finding_events)
    rc, out, err = run(capsys, _argv() + ["--dry-run"], store, inv)
    assert (rc, err) == (0, "")
    row = json.loads(out)
    assert row["dry_run"] is True and row["event"] == "decision"
    assert row["reason"] == "risk_accepted" and row["valid_until"] == ahead(90)
    assert row["rationale"]["basis"]["final_priority"] == "P1"
    assert store.finding_events == before


# ---------------------------------------------------------------- revoke


def revoke_args(pair=TOMCAT, note="Patched early."):
    argv = ["revoke", "--cve", pair[0], "--host", pair[1], "--by", "demo: risk owner"]
    return argv + (["--note", note] if note is not None else [])


def test_revoke_without_acceptance_is_refused(world, capsys):
    store, inv = world
    rc, _, err = run(capsys, revoke_args(), store, inv)
    assert rc == 2 and err == (
        "refusing: CVE-2026-1001 on web-ob-01 has no current acceptance to revoke\n"
    )
    assert decisions(store) == []


def test_revoke_writes_a_revocation_and_cannot_repeat(world, capsys):
    store, inv = world
    assert run(capsys, _argv(), store, inv)[0] == 0
    rc, out, _ = run(capsys, revoke_args(), store, inv)
    assert rc == 0
    e = decisions(store)[-1]
    assert out == f"{e['id']}\n"
    assert (e["reason"], e["valid_until"], e["run_id"]) == (
        "acceptance_revoked",
        None,
        None,
    )
    assert e["rationale"]["note"] == "Patched early."
    assert e["rationale"]["options"] == [] and e["rationale"]["risk"] is None
    rc, _, err = run(capsys, revoke_args(), store, inv)
    assert rc == 2 and "no current acceptance" in err


def test_revoke_needs_a_note(world, capsys):
    store, inv = world
    assert run(capsys, _argv(), store, inv)[0] == 0
    with pytest.raises(SystemExit) as exc:  # argparse: --note is required
        decide.main(revoke_args(note=None), store=store, inventory=inv)
    assert exc.value.code == 2
    rc, _, err = run(capsys, revoke_args(note=""), store, inv)
    assert rc == 2 and "--note is required" in err
    assert len(decisions(store)) == 1


def test_revoke_dry_run_writes_nothing(world, capsys):
    store, inv = world
    assert run(capsys, _argv(), store, inv)[0] == 0
    rc, out, _ = run(capsys, revoke_args() + ["--dry-run"], store, inv)
    assert rc == 0 and json.loads(out)["reason"] == "acceptance_revoked"
    assert len(decisions(store)) == 1


# ---------------------------------------------------------------- no side effects


def observable(store, inv):
    """What the daily and weekly machinery sees of the store."""
    pairs = sorted(store.current_findings())
    return {
        "status": {k: f["status"] for k, f in store.current_findings().items()},
        "fingerprints": store.latest_fingerprints(pairs),
        "reconcile": reconcile.report(reconcile.plan(store, inv)),
        "backlog": keys(store.deferred_backlog()),
        "for_reconcile": store.findings_for_reconcile(),
    }


def test_decisions_on_open_pairs_change_nothing_in_the_runs(world, capsys):
    store, inv = world
    before = observable(store, inv)
    assert run(capsys, _argv(), store, inv)[0] == 0  # assessed pair
    assert run(capsys, _argv(pair=DEFERRED[0]), store, inv)[0] == 0  # deferred pair
    assert run(capsys, revoke_args(), store, inv)[0] == 0
    assert len(decisions(store)) == 3
    assert observable(store, inv) == before
    assert before["reconcile"]["pairs"] == []
    # the next daily run: no event, no re-assessment, same backlog
    n_events = len(store.finding_events)
    s, llm = day(store, inv, cap=2)  # no NVD records: reconcile + fingerprints only
    assert s["reconcile"] == reconcile.empty_counts(5)
    assert len(store.finding_events) == n_events
    assert llm.calls == [] and s["stored_analyses"] == 0
    assert keys(store.deferred_backlog()) == DEFERRED
    # the same CVEs in the NVD window: the accepted pair keeps its fingerprint (not re-assessed)
    _, llm = day(store, inv, fx.ALL, cap=0)
    assert all(TOMCAT not in call for call in llm.calls)
    assert len(store.finding_events) == n_events
    # and the backlog pass works the deferred pair with a decision like any other
    llm = FakeAssessor()
    backlog_pass(store, inv, llm, cap=2)
    assert llm.calls == [DEFERRED[:2]]


def test_a_decision_after_retirement_leaves_the_pair_retired(world, capsys, tmp_path):
    store, inv = world
    assert run(capsys, _argv(pair=DC), store, inv)[0] == 0
    gone = inventory(tmp_path, drop_host("dc-ad-01"), name="gone.yaml")
    day(store, gone)
    assert store.current_findings()[DC]["status"] == "retired"
    # revoke is allowed on a retired pair with an acceptance: a decision after the retirement
    assert run(capsys, revoke_args(pair=DC), store, gone)[0] == 0
    assert store.finding_events[-1]["event"] == "decision"
    assert store.current_findings()[DC]["status"] == "retired"
    assert DC not in store.latest_fingerprints([DC])
    n_events = len(store.finding_events)
    _, llm = day(store, gone)
    assert len(store.finding_events) == n_events and llm.calls == []
    assert store.current_findings()[DC]["status"] == "retired"


def test_explain_refuses_to_start_without_agent_credentials(monkeypatch):
    """decide has a login of its own: test_risk_owner.py."""
    from cve_triage import explain

    for var in ("DATABASE_URL", "PGUSER", "PGPASSWORD"):
        monkeypatch.delenv(var, raising=False)
    with pytest.raises(SystemExit, match="no agent database credentials"):
        explain.main(list(TOMCAT))
