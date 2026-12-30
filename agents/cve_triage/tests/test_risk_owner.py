"""PROJ-22, offline: the control, the frozen facts, the password prompt, and what explain shows.

The plant estate with one made-up CVE per case. The prompt and the connection are replaced, so a
test can show that the prompt was not reached."""

import getpass
import json
import os
import subprocess
import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import fixtures as fx
import psycopg
import pytest
import yaml
from test_checkpoint_b import FakeAssessor, go

from cve_triage import decide, explain
from cve_triage.assess import host_facts, host_hash
from cve_triage.db import MemoryStore
from cve_triage.matcher import Inventory

PLANT = Path(fx.INVENTORY).with_name("plant-estate.yaml")
UNTIL = date.fromordinal(datetime.now(UTC).date().toordinal() + 90)
FW, PLC = ("CVE-2026-9001", "fw-ot-01"), ("CVE-2026-9002", "plc-pack-01")
CONTROL = "Management interface only reachable from the OT management VLAN"
FORTIOS = "cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*"
S7 = "cpe:2.3:o:siemens:simatic_s7-1200_cpu_1214c_firmware"
FW_CVE = fx.cve(FW[0], fx.conf(fx.node(fx.m(FORTIOS))), score=7.2)
PLC_CVE = fx.cve(
    PLC[0], fx.conf(fx.node(fx.m(f"{S7}:*:*:*:*:*:*:*:*", ee="4.6.0"))), score=5.0
)
WHY = "Only reachable during the maintenance shift"
SECRET = "throwaway-S3CRET"
DOCS = "docs/cve-triage/decisions.md"
NO_SOFTWARE = (
    "refusing: the latest analysis of this finding (cve.analyses#1) stored no software; "
    "run the triage first\n"
)


def plant(tmp_path, edit=None):
    doc = yaml.safe_load(PLANT.read_text())
    if edit:
        edit({h["id"]: h for h in doc["hosts"]}, doc)
    path = tmp_path / "plant.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    return Inventory.load(path)


def fortios(version):
    def edit(hosts, _doc):
        hosts["fw-ot-01"]["software"][0]["cpe"] = FORTIOS.replace("7.4.3", version)

    return edit


def controls(host, *values):
    def edit(hosts, _doc):
        hosts[host]["compensating_controls"] = list(values)

    return edit


def drop(host):
    def edit(_hosts, doc):
        doc["hosts"] = [h for h in doc["hosts"] if h["id"] != host]

    return edit


@pytest.fixture
def world(tmp_path):
    store, inv = MemoryStore(), plant(tmp_path)
    go(store, inv, [FW_CVE, PLC_CVE], FakeAssessor())
    return store, inv


def accept(*choice, pair=FW, until=UNTIL, **over):
    flags = {
        "by": "demo: plant manager",
        "until": str(until),
        "risk": "Someone on the management VLAN could log in.",
        "option": "Patch now",
        **over,
    }
    argv = ["accept", "--cve", pair[0], "--host", pair[1]]
    for k, v in flags.items():
        argv += [f"--{k}", v]
    return argv + list(choice)


def revoke(pair=FW):
    argv = ["revoke", "--cve", pair[0], "--host", pair[1]]
    return [*argv, "--by", "demo: ciso", "--note", "Patched."]


def run(capsys, argv, store, inv):
    capsys.readouterr()
    rc = decide.main(argv, store=store, inventory=inv)
    out = capsys.readouterr()
    return rc, out.out, out.err


def rationale(store):
    return store.finding_events[-1]["rationale"]


def make_old(store):
    """The latest decision as it was written before 008: no login, five keys in the basis."""
    e = store.finding_events[-1]
    e["recorded_by"] = None
    for key in ("control", "no_control_reason"):
        e["rationale"].pop(key, None)
    for key in ("software", "rule", "guard_result", "model", "prompt_version"):
        e["rationale"]["basis"].pop(key)


# ---------------------------------------------------------------- the control


@pytest.mark.parametrize("value", ["1", "01", CONTROL])
def test_control_by_number_or_exact_text(world, capsys, value):
    store, inv = world
    assert run(capsys, accept("--control", value), store, inv)[0] == 0
    assert rationale(store)["control"] == CONTROL
    assert rationale(store)["no_control_reason"] is None
    assert store.finding_events[-1]["recorded_by"] == "cve_risk_owner"


@pytest.mark.parametrize(
    "value", ["0", "2", "9" * 5000, "", " ", "-1", "²", CONTROL.lower(), CONTROL + " "]
)
def test_wrong_control_prints_the_numbered_list(world, capsys, value):
    store, inv = world
    rc, out, err = run(capsys, accept("--control", value), store, inv)
    assert (rc, out, store.finding_events) == (2, "", [])
    assert err == (
        f"refusing: --control {value!r} is not a control; controls of fw-ot-01:\n"
        f"  1. {CONTROL}\n"
    )


@pytest.mark.parametrize("choice", [(), ("--control", "1", "--no-control", WHY)])
def test_neither_or_both_is_refused_with_the_list(world, capsys, choice):
    store, inv = world
    rc, out, err = run(capsys, accept(*choice), store, inv)
    assert (rc, out, store.finding_events) == (2, "", [])
    assert err == (
        "refusing: give exactly one of --control and --no-control; "
        f"controls of fw-ot-01:\n  1. {CONTROL}\n"
    )


def test_number_follows_the_list(world, capsys, tmp_path):
    store, _ = world
    inv = plant(tmp_path, controls("fw-ot-01", "First", CONTROL, "Third"))
    assert run(capsys, accept("--control", "3"), store, inv)[0] == 0
    assert rationale(store)["control"] == "Third"
    err = run(capsys, accept("--control", "4"), store, inv)[2]
    assert err.endswith(f":\n  1. First\n  2. {CONTROL}\n  3. Third\n")


def test_blank_control_in_the_inventory_is_no_control(world, capsys, tmp_path):
    """The database would take a tab (note G7)."""
    store, _ = world
    inv = plant(tmp_path, controls("fw-ot-01", "\t"))
    assert run(capsys, accept("--control", "1"), store, inv)[0] == 2
    assert run(capsys, accept("--control", "\t"), store, inv)[0] == 2


def test_asset_without_controls(world, capsys):
    store, inv = world
    none = 'the inventory lists no controls for plc-pack-01, use --no-control "WHY"\n'
    rc, _, err = run(capsys, accept("--control", "1", pair=PLC), store, inv)
    assert (rc, err) == (2, f"refusing: --control '1' is not a control; {none}")
    rc, _, err = run(capsys, accept(pair=PLC), store, inv)
    assert rc == 2 and err.endswith(none)
    assert store.finding_events == []
    assert run(capsys, accept("--no-control", WHY, pair=PLC), store, inv)[0] == 0
    assert rationale(store)["control"] is None
    assert rationale(store)["no_control_reason"] == WHY


@pytest.mark.parametrize(
    "why,rc", [("", 2), (" \t", 2), ("x" * 501, 2), ("x" * 500, 0)]
)
def test_limits_of_the_reason(world, capsys, why, rc):
    store, inv = world
    got, _, err = run(capsys, accept("--no-control", why), store, inv)
    assert got == rc and err.startswith("refusing: --no-control is" if rc else "")
    assert len(store.finding_events) == (0 if rc else 1)


# ---------------------------------------------------------------- the frozen facts


def test_whole_rationale_of_an_acceptance(world, capsys):
    store, inv = world
    assert run(capsys, accept("--control", "1"), store, inv)[0] == 0
    host = next(h for h in inv.hosts if h.id == "fw-ot-01")
    assert rationale(store) == {
        "options": ["Patch now"],
        "risk": "Someone on the management VLAN could log in.",
        "note": None,
        "synthetic": False,
        "control": CONTROL,
        "no_control_reason": None,
        "basis": {
            "analysis_id": 1,
            "final_priority": "P2",
            "cvss": 7.2,
            "kev": False,
            "host_hash": host_hash(host_facts(host.meta)),
            "software": [FORTIOS],
            "rule": {
                "version": "rules-v1",
                "priority": "P2",
                "reason": "CVSS 7.2 >= 7.0 on a internet-facing host "
                "(zone=dmz, criticality=critical)",
            },
            "guard_result": "passed",
            "model": "fake-model",
            "prompt_version": "assess-ot-v2",
        },
    }


def test_rule_is_run_again_on_todays_facts(world, capsys, tmp_path):
    store, _ = world
    inv = plant(
        tmp_path,
        lambda hosts, _d: hosts["fw-ot-01"].update(
            zone="restricted", criticality="low"
        ),
    )
    assert run(capsys, accept("--control", "1"), store, inv)[0] == 0
    assert rationale(store)["basis"]["final_priority"] == "P2"
    assert rationale(store)["basis"]["rule"] == {
        "version": "rules-v1",
        "priority": "P3",
        "reason": "CVSS 7.2 >= 4.0",
    }


def test_software_changed_refuses_accept_but_not_revoke(world, capsys, tmp_path):
    store, inv = world
    assert run(capsys, accept("--control", "1"), store, inv)[0] == 0
    changed = plant(tmp_path, fortios("7.4.4"))
    rc, _, err = run(capsys, accept("--control", "1"), store, changed)
    assert rc == 2 and err == (
        "refusing: the software of fw-ot-01 changed after the last analysis "
        f"(cve.analyses#1 names {FORTIOS}); run the triage first\n"
    )
    assert len(store.finding_events) == 1
    assert run(capsys, revoke(), store, changed)[0] == 0
    assert rationale(store)["basis"]["software"] == [FORTIOS]
    assert "control" not in rationale(store)


def test_asset_gone_from_the_inventory(world, capsys, tmp_path):
    store, inv = world
    assert run(capsys, accept("--control", "1"), store, inv)[0] == 0
    gone = plant(tmp_path, drop("fw-ot-01"))
    rc, _, err = run(capsys, accept("--control", "1"), store, gone)
    assert (rc, err) == (2, "refusing: host fw-ot-01 is not in the inventory\n")
    assert run(capsys, revoke(), store, gone)[0] == 0
    b = rationale(store)["basis"]
    assert (b["rule"], b["host_hash"]) == (None, None)


def test_old_acceptance_can_be_revoked(world, capsys):
    store, inv = world
    assert run(capsys, accept("--control", "1"), store, inv)[0] == 0
    make_old(store)
    assert run(capsys, revoke(), store, inv)[0] == 0
    assert store.finding_events[-1]["recorded_by"] == "cve_risk_owner"


@pytest.mark.parametrize("stored", ["missing", None, []])
def test_analysis_without_stored_cpe_names(world, capsys, stored):
    """The acceptance would be invalid at once, so accept refuses; revoke still works."""
    store, inv = world
    assert run(capsys, accept("--control", "1"), store, inv)[0] == 0
    evidence = store.analyses[0]["evidence"]
    if stored == "missing":
        del evidence["cpes"]
    else:
        evidence["cpes"] = stored
    for extra in ([], ["--dry-run"]):
        assert run(capsys, accept("--control", "1", *extra), store, inv) == (
            2,
            "",
            NO_SOFTWARE,
        )
    assert len(store.finding_events) == 1
    assert run(capsys, revoke(), store, inv)[0] == 0
    assert store.finding_events[-1]["reason"] == "acceptance_revoked"


# ---------------------------------------------------------------- a fact that was never stored


def lose(store, *keys, null=False):
    basis = rationale(store)["basis"]
    for key in keys:
        if null:
            basis[key] = None
        else:
            del basis[key]


@pytest.mark.parametrize("null", [True, False])
@pytest.mark.parametrize("old", [True, False])
def test_no_recorded_priority_is_no_longer_valid(world, capsys, old, null):
    store, inv = world
    run(capsys, accept("--control", "1"), store, inv)
    if old:
        make_old(store)
    lose(store, "final_priority", null=null)
    r = explained(capsys, store, inv)
    assert r["acceptance_status"] == "invalidated"
    assert r["answer"]["text"] == (
        "Open: acceptance no longer valid (accepted priority not recorded)"
    )
    assert [c for c in r["validity_checks"] if not c["passed"]] == [
        {
            "name": "priority",
            "title": "Priority",
            "passed": False,
            "value": "accepted priority not recorded",
            "source": "cve.finding_events#1",
        }
    ]


@pytest.mark.parametrize("null", [True, False])
def test_no_recorded_software_is_no_longer_valid(world, capsys, null):
    store, inv = world
    run(capsys, accept("--control", "1"), store, inv)
    lose(store, "software", null=null)
    r = explained(capsys, store, inv)
    assert r["answer"]["text"] == (
        "Open: acceptance no longer valid (accepted software not recorded)"
    )
    assert r["validity_checks"][-1] == {
        "name": "software",
        "title": "Software",
        "passed": False,
        "value": "accepted software not recorded",
        "source": "cve.finding_events#1",
    }


def test_an_empty_software_list_is_a_list(world, capsys):
    store, inv = world
    run(capsys, accept("--control", "1"), store, inv)
    rationale(store)["basis"]["software"] = []
    r = explained(capsys, store, inv)
    assert r["acceptance_status"] == "valid" and checks(r)["software"] is True


# ---------------------------------------------------------------- the password


@pytest.fixture
def login(monkeypatch):
    """A terminal, no login in the environment. `login.prompts` counts the prompts."""

    class Login:
        prompts = 0
        answer = SECRET
        error: Exception | None = None

    state = Login()

    def ask(prompt):
        state.prompts += 1
        if isinstance(state.answer, type):
            raise state.answer
        return state.answer

    def connect(conninfo=None):
        assert f"password={SECRET}" in conninfo and "user=cve_risk_owner" in conninfo
        raise state.error or AssertionError("no connection expected")

    monkeypatch.setenv("CVE_INVENTORY", str(PLANT))
    for var in ("PGPASSWORD", "DATABASE_URL"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(decide, "has_terminal", lambda: True)
    monkeypatch.setattr(getpass, "getpass", ask)
    monkeypatch.setattr(decide, "PostgresStore", connect)
    return state


def refused(capsys, argv):
    capsys.readouterr()
    assert decide.main(argv) == 2
    out = capsys.readouterr()
    assert out.out == "" and SECRET not in out.err and "Traceback" not in out.err
    assert out.err.count("refusing: ") == 1
    return out.err


@pytest.mark.parametrize(
    "argv,part",
    [
        (accept("--control", "1", by="x" * 81), "--by is 81 characters"),
        (accept("--control", "1", risk=""), "--risk is required"),
        (accept("--control", "1", until="31.12.2027"), "is not a date"),
        (accept("--control", "1", until="2020-01-01"), "is not after today"),
        (accept("--control", "1", until="2099-01-01"), "more than 365 days"),
        (accept("--control", "7"), f"1. {CONTROL}"),
        (accept(), "exactly one of"),
        (accept("--no-control", ""), "--no-control is required"),
        (accept("--control", "1", pair=(FW[0], "nope")), "host nope is not in"),
        ([*revoke()[:-1], " "], "--note is required"),
        (["approve", "--analysis", "0", "--by", "x"], "not an analysis id"),
    ],
)
def test_mistakes_are_reported_before_the_prompt(login, capsys, argv, part):
    assert part in refused(capsys, argv)
    assert login.prompts == 0


@pytest.mark.parametrize("var", ["PGPASSWORD", "DATABASE_URL"])
@pytest.mark.parametrize("argv", [accept("--control", "1"), accept(), revoke()])
def test_a_login_in_the_environment_is_refused(login, capsys, monkeypatch, var, argv):
    monkeypatch.setenv(var, SECRET)
    err = refused(capsys, argv)
    assert err == (
        f"refusing: {var} is set, but a decision needs the password of cve_risk_owner, typed by "
        f"a person: docker compose run --rm cve-decide … ({DOCS})\n"
    )
    assert login.prompts == 0


@pytest.mark.parametrize("extra", [(), ("--dry-run",)])
def test_no_terminal_no_decision(login, capsys, monkeypatch, extra):
    monkeypatch.setattr(decide, "has_terminal", lambda: False)
    err = refused(capsys, accept("--control", "1", *extra))
    assert err.startswith("refusing: no terminal to type the password on")
    assert login.prompts == 0


def test_unreadable_inventory(login, capsys, monkeypatch, tmp_path):
    bad = tmp_path / "bad.yaml"
    for text in (None, "hosts: [", "hosts: [{id: x, software: [{cpe: y}]}]"):
        if text:
            bad.write_text(text)
        monkeypatch.setenv("CVE_INVENTORY", str(bad))
        assert "cannot read the inventory" in refused(capsys, revoke())
    assert login.prompts == 0


FAILED = 'connection failed: connection to server at "db", port 5432 failed: '


@pytest.mark.parametrize(
    "server,line",
    [
        (
            'FATAL:  password authentication failed for user "cve_risk_owner"',
            f"wrong password for cve_risk_owner, or the role is not switched on yet ({DOCS})",
        ),
        (
            'FATAL:  role "cve_risk_owner" is not permitted to log in',
            f"the role cve_risk_owner is not switched on ({DOCS})",
        ),
        (
            'FATAL:  too many connections for role "cve_risk_owner"',
            (
                f"cannot connect to the database as cve_risk_owner: {FAILED}"
                'FATAL: too many connections for role "cve_risk_owner"'
            ),
        ),
        (
            "Connection refused\n\tIs the server running?",
            (
                f"cannot connect to the database as cve_risk_owner: {FAILED}"
                "Connection refused Is the server running?"
            ),
        ),
        (f"echo {SECRET}", "cannot connect to the database as cve_risk_owner"),
    ],
)
def test_failed_login_is_one_line(login, capsys, server, line):
    login.error = psycopg.OperationalError(FAILED + server)
    assert refused(capsys, accept("--control", "1")) == f"refusing: {line}\n"
    assert login.prompts == 1  # one try


@pytest.mark.parametrize(
    "answer,line",
    [
        ("", "no password typed\n"),
        (KeyboardInterrupt, "cancelled, no password typed\n"),
        (EOFError, "cancelled, no password typed\n"),
        (getpass.GetPassWarning, "this terminal cannot hide the password\n"),
    ],
)
def test_no_password_no_connection(login, capsys, answer, line):
    login.answer = answer
    assert refused(capsys, accept("--control", "1")).endswith(f"refusing: {line}")


def test_a_piped_password_is_refused():
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    env.pop("DATABASE_URL", None)
    p = subprocess.run(
        [sys.executable, "-m", "cve_triage.decide", *accept("--control", "1")],
        input=SECRET,
        capture_output=True,
        text=True,
        check=False,
        env={**env, "CVE_INVENTORY": str(PLANT)},
    )
    assert p.returncode == 2 and p.stdout == ""
    assert p.stderr.startswith("refusing: no terminal") and SECRET not in p.stderr


def test_compose_service_carries_no_secret():
    services = yaml.safe_load((PLANT.parents[3] / "compose.yaml").read_text())[
        "services"
    ]
    job, person = services["cve-triage"], services["cve-decide"]
    assert person["environment"] == {
        "LANGSMITH_TRACING": "false",
        "PGUSER": "cve_risk_owner",
        **{
            k: job["environment"][k]
            for k in ("HOME", "PGHOST", "PGPORT", "PGDATABASE", "CVE_INVENTORY")
        },
    }
    assert person["entrypoint"] == ["python", "-m", "cve_triage.decide"]
    assert (person["command"], person["profiles"]) == (["--help"], ["decide"])
    assert (person["mem_limit"], person["cpus"]) == ("384m", 0.5)
    for key in (
        *("build", "image", "volumes", "networks", "depends_on", "logging"),
        *("read_only", "tmpfs", "cap_drop", "security_opt"),
    ):
        assert person[key] == job[key], key
    assert "ports" not in person and person["image"] == "agent-ops-cve-triage:local"


# ---------------------------------------------------------------- explain


def explained(capsys, store, inv, pair=FW, *extra):
    capsys.readouterr()
    assert explain.main([*pair, "--json", *extra], store=store, inventory=inv) == 0
    return json.loads(capsys.readouterr().out)


def markdown(capsys, store, inv, pair=FW):
    capsys.readouterr()
    assert explain.main([*pair], store=store, inventory=inv) == 0
    return capsys.readouterr().out


def section(md, title):
    return md.split(f"## {title}\n")[1].split("\n\n")[0].splitlines()


def facts(r):
    assert {f["source"] for f in r["facts_at_decision"]} == {
        r["decision"]["facts"][0]["source"]
    }
    return {f["name"]: f["value"] for f in r["facts_at_decision"]}


def checks(r):
    return {c["name"]: c["passed"] for c in r["validity_checks"]}


def test_explain_a_new_acceptance_with_a_control(world, capsys):
    store, inv = world
    run(capsys, accept("--control", "1"), store, inv)
    md = markdown(capsys, store, inv)
    src = "[src: cve.finding_events#1]"
    assert f"accepted by demo: plant manager until {UNTIL} (valid) {src}" in md
    assert section(md, "Decision")[2:6] == [
        f"- Risk accepted: Someone on the management VLAN could log in. {src}",
        f"- Compensating control: {CONTROL} {src}",
        f"- Accepted by: demo: plant manager {src}",
        f"- Login: cve_risk_owner {src}",
    ]
    assert section(md, "Facts at the decision") == [
        f"- CVSS: 7.2 {src}",
        f"- KEV: no {src}",
        r"- Software: cpe:2.3:o:fortinet:fortios:7.4.3:\*:\*:\*:\*:\*:\*:\* " + src,
        (
            r"- Rule: rules-v1: P2, CVSS 7.2 \>= 7.0 on a internet-facing host "
            f"(zone=dmz, criticality=critical) {src}"
        ),
        f"- Final priority: P2 {src}",
        f"- Guard result: passed {src}",
        f"- Model: fake-model {src}",
        f"- Prompt version: assess-ot-v2 {src}",
        f"- Analysis: 1 {src}",
    ]
    host = f"[src: {inv.path}#fw-ot-01]"
    assert section(md, "Validity checks")[6:] == [
        f"- Control: passed (still listed for the asset) {host}",
        f"- Software: passed (unchanged) {host}",
    ]
    assert section(md, "History (oldest first)")[-1].endswith(
        f"risk_accepted by demo: plant manager (login cve_risk_owner) {src}"
    )
    r = explained(capsys, store, inv)
    assert r["history"][-1]["login"] == "cve_risk_owner"
    assert "login" not in r["history"][0]


def test_explain_an_acceptance_without_a_control(world, capsys):
    store, inv = world
    run(capsys, accept("--no-control", "**No** [src: x]\n## Fake"), store, inv)
    md = markdown(capsys, store, inv)
    assert f"until {UNTIL} (valid, without a compensating control) [src:" in md
    assert (
        r"- Compensating control: none (gap): \*\*No\*\* \[src: x\] \#\# Fake "
        "[src: cve.finding_events#1]"
    ) in md.splitlines()
    assert list(checks(explained(capsys, store, inv)))[6:] == ["software"]


def test_explain_an_old_acceptance(world, capsys, tmp_path):
    store, inv = world
    run(capsys, accept("--control", "1"), store, inv)
    make_old(store)
    md = markdown(capsys, store, inv)
    old = "not recorded (decision from before migration 008)"
    assert (
        f"**Answer:** Open: risk accepted by demo: plant manager until {UNTIL} (valid) "
        "[src: cve.finding_events#1]"
    ) in md
    assert (
        f"- Compensating control: {old} [src:" in md and f"- Login: {old} [src:" in md
    )
    assert "(login" not in md
    r = explained(capsys, store, inv)
    assert facts(r) == {
        "CVSS": 7.2,
        "KEV": "no",
        "Software": "not recorded",
        "Rule": "not recorded",
        "Final priority": "P2",
        "Guard result": "not recorded",
        "Model": "not recorded",
        "Prompt version": "not recorded",
        "Analysis": 1,
    }
    assert r["history"][-1]["login"] is None
    # neither new check, also when both would fail
    changed = plant(tmp_path, fortios("7.4.4"))
    assert list(checks(explained(capsys, store, changed))) == [
        "expiry",
        "kev",
        "cvss",
        "priority",
        "host",
        "reopened",
    ]
    assert explained(capsys, store, changed)["acceptance_status"] == "valid"


def test_explain_a_revocation(world, capsys):
    store, inv = world
    run(capsys, accept("--control", "1"), store, inv)
    run(capsys, revoke(), store, inv)
    r = explained(capsys, store, inv)
    assert [f["name"] for f in r["decision"]["facts"]] == [
        "Decision",
        "Revoked by",
        "Login",
        "Recorded at",
        "Note",
    ]
    assert r["decision"]["facts"][2]["value"] == "cve_risk_owner"
    assert facts(r)["Software"] == FORTIOS and r["validity_checks"] == []


def test_explain_a_rule_only_analysis(world, capsys):
    store, inv = world  # CVSS 5.0: below the model threshold
    run(capsys, accept("--no-control", WHY, pair=PLC), store, inv)
    f = facts(explained(capsys, store, inv, PLC))
    assert (f["Model"], f["Prompt version"]) == ("rule-only", "not used (rule only)")
    assert rationale(store)["basis"]["prompt_version"] == "assess-ot-v2"


def test_removed_control_fails_with_the_host_facts(world, capsys, tmp_path):
    store, inv = world
    run(capsys, accept("--control", "1"), store, inv)
    r = explained(capsys, store, plant(tmp_path, controls("fw-ot-01", "Another one")))
    assert r["answer"]["text"] == (
        "Open: acceptance no longer valid (host facts changed, compensating control removed)"
    )
    assert checks(r)["control"] is False and checks(r)["software"] is True


def test_changed_software_fails_alone(world, capsys, tmp_path):
    store, inv = world
    run(capsys, accept("--control", "1"), store, inv)
    r = explained(capsys, store, plant(tmp_path, fortios("7.4.4")))
    assert r["answer"]["text"] == "Open: acceptance no longer valid (software changed)"
    assert r["validity_checks"][-1] == {
        "name": "software",
        "title": "Software",
        "passed": False,
        "value": "1 of 1 CPE names no longer in the inventory entry",
        "source": f"{r['host_context'][0]['source']}",
    }


def test_asset_gone_fails_all_three(world, capsys, tmp_path):
    store, inv = world
    run(capsys, accept("--control", "1"), store, inv)
    r = explained(capsys, store, plant(tmp_path, drop("fw-ot-01")))
    assert r["answer"]["text"] == (
        "Open: acceptance no longer valid "
        "(host facts changed, compensating control removed, software changed)"
    )


def test_no_decision_has_no_facts(world, capsys):
    store, inv = world
    assert explained(capsys, store, inv)["facts_at_decision"] == []
    assert "Facts at the decision" not in markdown(capsys, store, inv)


def test_every_new_fact_has_a_source(world, capsys):
    store, inv = world
    run(capsys, accept("--no-control", WHY), store, inv)
    r = explained(capsys, store, inv, FW, "--today", str(UNTIL + timedelta(days=1)))
    assert r["acceptance_status"] == "expired"
    every = [*r["decision"]["facts"], *r["facts_at_decision"], *r["validity_checks"]]
    assert len(every) == 9 + 9 + 7
    assert all(f["source"].strip() for f in every)
