"""Eval freeze, offline: in-memory store, the real inventory, a fake embedder."""

import io
import json
from datetime import UTC, datetime

import fixtures as fx
import pytest

from cve_triage.assess import PROMPT_VERSION, Candidate, build_prompt
from cve_triage.db import MemoryStore
from cve_triage.evals.cases import EvalCase
from cve_triage.evals.freeze import FreezeError, freeze_cases, freeze_to
from cve_triage.matcher import Inventory
from cve_triage.normalize import normalize

NOW = datetime(2026, 12, 12, 9, 30, tzinfo=UTC)
DIMS = 4
LOW_CVSS = fx.cve("CVE-2026-2001", *fx.TOMCAT["configurations"], score=5.0)
TOMCAT_CASE = EvalCase(
    "t01", "CVE-2026-1001", "web-ob-01", "P1", "Tomcat RCE on the web front end", ("x",)
)
LOW_CASE = EvalCase("t02", "CVE-2026-2001", "web-ob-01", "P3", "Low score", ())
MISSING_CASE = EvalCase("t03", "CVE-2099-0001", "web-ob-01", "P2", "Not cached", ())
BOUND_CASE = EvalCase("t04", "CVE-2026-1003", "pay-gw-01", "P2", "On a bound", ())


@pytest.fixture(scope="module")
def inv():
    return Inventory.load(fx.INVENTORY)


def embed(texts):
    return [[1.0, 0.0, 0.0, 0.0] for _ in texts]


def analysis(cve_id, host_id, vector, final="P2"):
    return {
        "run_id": 7,
        "cve_id": cve_id,
        "host_id": host_id,
        "final_priority": final,
        "rule_priority": "P2",
        "guard_result": "passed",
        "rationale": f"{cve_id} on {host_id}.",
        "embedding": vector,
    }


@pytest.fixture
def store():
    s = MemoryStore()
    for raw in (fx.TOMCAT, fx.OPENSSH_ON_BOUND, LOW_CVSS):
        s.cves[raw["id"]] = (normalize(raw), raw)
    s.analyses = [
        # the case's own pair, most similar of all: must never be recalled
        analysis("CVE-2026-1001", "web-ob-01", [1.0, 0.0, 0.0, 0.0], "P4"),
        analysis("CVE-2026-1001", "web-ob-01", [0.99, 0.1, 0.0, 0.0], "P4"),
        analysis(
            "CVE-2026-1001", "lb-dmz-01", [0.9, 0.4, 0.0, 0.0]
        ),  # same CVE, other host
        analysis(
            "CVE-2026-2001", "web-ob-01", [0.8, 0.6, 0.0, 0.0]
        ),  # another eval case
        analysis("CVE-2026-1005", "fw-edge-01", [0.6, 0.8, 0.0, 0.0]),
        analysis("CVE-2026-1008", "dc-ad-01", [0.0, 1.0, 0.0, 0.0]),
    ]
    return s


def freeze(store, inv, cases, **kw):
    return freeze_cases(
        cases, store, inv, embed, 3, source_commit="abc123", now=NOW, **kw
    )


def test_same_pair_is_excluded_and_the_next_best_fill_the_gap(store, inv):
    (line,) = freeze(store, inv, [TOMCAT_CASE])
    recalled = line["inputs"]["recalled_analyses"]
    assert [(r["cve_id"], r["host_id"]) for r in recalled] == [
        ("CVE-2026-1001", "lb-dmz-01"),
        ("CVE-2026-2001", "web-ob-01"),
        ("CVE-2026-1005", "fw-edge-01"),
    ]
    assert [r["similarity"] for r in recalled] == [0.914, 0.8, 0.6]


def test_frozen_line_shape(store, inv):
    (line,) = freeze(store, inv, [TOMCAT_CASE])
    assert line["case_id"] == "t01"
    assert line["outputs"] == {
        "label": "P1",
        "label_reason": "Tomcat RCE on the web front end",
    }
    assert line["metadata"] == {
        "tags": ["x"],
        "frozen_at": "2026-12-12T09:30:00+00:00",
        "prompt_version": PROMPT_VERSION,
        "source_commit": "abc123",
    }
    inputs = line["inputs"]
    assert inputs["cve_id"] == "CVE-2026-1001" and inputs["host_id"] == "web-ob-01"
    assert inputs["rule_priority"] == "P1"
    assert inputs["affected_software"] == ["apache tomcat 9.0.80"]
    assert inputs["controls"] == inv_controls(inv, "web-ob-01")
    assert inputs["controls"]  # web-ob-01 lists controls; the guard needs them


def inv_controls(inv, host_id):
    (host,) = [h for h in inv.hosts if h.id == host_id]
    return host.meta["compensating_controls"]


def test_input_keys_are_the_production_prompt_facts_plus_controls(store, inv):
    (line,) = freeze(store, inv, [TOMCAT_CASE])
    production = Candidate("C", "H", [], {}, {}, "P3", "r", {})
    facts = json.loads(build_prompt(production)[1][1])
    assert set(line["inputs"]) == set(facts) | {"controls"}
    assert set(line["inputs"]["cve"]) == set(facts["cve"])
    assert "controls" not in facts  # for the guard only, never in the prompt


def test_case_below_the_cvss_threshold_is_still_frozen(store, inv):
    lines = freeze(store, inv, [TOMCAT_CASE, LOW_CASE])
    assert [x["case_id"] for x in lines] == ["t01", "t02"]
    low = lines[1]["inputs"]
    assert low["cve"]["cvss_score"] == 5.0
    assert low["rule_priority"] == "P3"


@pytest.mark.parametrize(
    ("case", "message"),
    [
        (MISSING_CASE, "t03: CVE-2099-0001 is not in the CVE cache"),
        (
            BOUND_CASE,
            "t04: the matcher no longer says affected for CVE-2026-1003 on pay-gw-01 (needs_review)",
        ),
    ],
)
def test_a_failing_case_stops_the_freeze_with_stdout_empty(
    store, inv, capsys, case, message
):
    with pytest.raises(FreezeError) as err:
        freeze(store, inv, [TOMCAT_CASE, case])
    assert err.value.problems == [message]

    out = io.StringIO()
    with pytest.raises(SystemExit) as stop:
        freeze_to(out, [TOMCAT_CASE, case], store, inv, embed, 3, now=NOW)
    assert stop.value.code == "freeze failed: 1 case(s), nothing written"
    assert out.getvalue() == ""
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"error: {message}" in captured.err


def test_every_failing_case_is_named(store, inv):
    with pytest.raises(FreezeError) as err:
        freeze(store, inv, [MISSING_CASE, TOMCAT_CASE, BOUND_CASE])
    assert [p.split(":")[0] for p in err.value.problems] == ["t03", "t04"]


def test_freeze_to_writes_one_json_line_per_case_in_case_order(store, inv, capsys):
    out = io.StringIO()
    n = freeze_to(out, [LOW_CASE, TOMCAT_CASE], store, inv, embed, 3, now=NOW)
    lines = [json.loads(x) for x in out.getvalue().splitlines()]
    assert n == 2 and [x["case_id"] for x in lines] == ["t02", "t01"]
    assert capsys.readouterr().out == ""  # progress goes to stderr only
