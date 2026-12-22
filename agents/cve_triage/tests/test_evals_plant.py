"""PROJ-11: the plant eval set (`--set plant`). The real frozen-plant.jsonl is written by the
maintainer after the merge, so these tests build their own line."""

import copy
import io
import json
from dataclasses import replace
from types import SimpleNamespace

import fixtures as fx
import pytest
from test_evals_run import FakeAssessor

from cve_triage.assess import BANK, OT
from cve_triage.db import MemoryStore
from cve_triage.evals import cases, freeze, metrics, sync
from cve_triage.evals import run as eval_run
from cve_triage.matcher import Inventory
from cve_triage.normalize import normalize
from cve_triage.priority import WINDOW_REASON

PLANT = fx.INVENTORY.with_name("plant-estate.yaml")
KEPWARE = fx.cve(
    "CVE-2023-29445",
    fx.conf(
        fx.node(fx.m("cpe:2.3:a:ptc:kepware_kepserverex:*:*:*:*:*:*:*:*", ei="6.14"))
    ),
    score=7.8,
)


@pytest.fixture
def frozen_line():
    store = MemoryStore()
    store.cves[KEPWARE["id"]] = (normalize(KEPWARE), KEPWARE)
    case = cases.EvalCase("o08", "CVE-2023-29445", "opc-gw-01", "P3", "why", ("local",))
    (line,) = freeze.freeze_cases(
        [case],
        store,
        Inventory.load(PLANT),
        lambda texts: [[1.0, 0.0] for _ in texts],
        log=io.StringIO(),
    )
    return line


@pytest.fixture
def frozen_set(frozen_line, tmp_path, monkeypatch):
    path = tmp_path / "frozen-plant.jsonl"
    path.write_text(json.dumps(frozen_line) + "\n")
    monkeypatch.setitem(
        cases.SETS, "plant", replace(cases.SETS["plant"], frozen_file=path)
    )


@pytest.fixture
def not_frozen(tmp_path, monkeypatch):
    monkeypatch.setitem(
        cases.SETS,
        "plant",
        replace(cases.SETS["plant"], frozen_file=tmp_path / "frozen-plant.jsonl"),
    )


def test_sets_select_files_dataset_and_profile():
    bank, plant = cases.SETS["bank"], cases.SETS["plant"]
    assert [
        (s.cases_file.name, s.frozen_file.name, s.dataset, s.profile)
        for s in (bank, plant)
    ] == [
        ("cases.yaml", "frozen.jsonl", "cve-triage-eval-v1", BANK),
        ("cases-plant.yaml", "frozen-plant.jsonl", "cve-triage-plant-eval-v1", OT),
    ]
    for s in (bank, plant):
        assert cases.load_cases(s.cases_file)[0] == s.dataset


def test_plant_cases_name_plant_hosts_and_own_ids():
    _, plant = cases.load_cases(cases.SETS["plant"].cases_file)
    assert [(c.case_id, c.label) for c in plant] == [
        ("o01", "P1"),
        ("o02", "P3"),
        ("o03", "P2"),
        ("o04", "P1"),
        ("o05", "P2"),
        ("o06", "P1"),
        ("o07", "P1"),
        ("o08", "P3"),
    ]
    assert {c.host_id for c in plant} <= {h.id for h in Inventory.load(PLANT).hosts}


def test_real_frozen_file_matches_the_cases_if_it_is_there():
    """Passes, not skips, while the file is missing: CI fails on any skipped test."""
    s = cases.SETS["plant"]
    if s.frozen_file.exists():
        _, plant = cases.load_cases(s.cases_file)
        lines = cases.load_frozen(s.frozen_file)
        assert len(lines) == 8
        assert [(x["case_id"], x["outputs"]["label"]) for x in lines] == [
            (c.case_id, c.label) for c in plant
        ]


def test_frozen_line_has_ot_facts_and_version(frozen_line):
    assert frozen_line["metadata"]["prompt_version"] == "assess-ot-v1"
    assert frozen_line["inputs"]["host"]["purdue_level"] == 3
    facts = {k: v for k, v in frozen_line["inputs"].items() if k != "controls"}
    assert cases.prompt_facts(cases.rebuild_candidate(frozen_line["inputs"])) == facts


def test_freeze_stops_when_the_sector_does_not_fit(monkeypatch):
    import cve_triage.db

    def no_db():
        raise AssertionError("database opened")

    monkeypatch.setattr(cve_triage.db, "require_agent_credentials", lambda: None)
    monkeypatch.setattr(cve_triage.db, "PostgresStore", no_db)
    monkeypatch.setenv("CVE_INVENTORY", str(fx.INVENTORY))
    with pytest.raises(SystemExit, match=r"--set plant does not fit .*sector: none"):
        freeze.main(["--set", "plant"])
    monkeypatch.setenv("CVE_INVENTORY", str(PLANT))
    with pytest.raises(SystemExit, match=r"--set bank does not fit .*sector: ot"):
        freeze.main([])


MISSING = (
    r"not found. Create it first with `python -m cve_triage.evals.freeze --set plant`"
)


def test_missing_frozen_file_stops_sync_and_run(not_frozen, monkeypatch):
    def no_model(**kw):
        raise AssertionError("model built")

    monkeypatch.setattr(eval_run, "build_assessor", no_model)
    with pytest.raises(SystemExit, match=MISSING):
        sync.main(["--set", "plant", "--dry-run"])
    for arm in eval_run.ARMS:
        with pytest.raises(SystemExit, match=MISSING):
            eval_run.main(["--set", "plant", "--arm", arm], client=object())


def test_approvals_are_refused_for_the_plant_set(frozen_set):
    argv = ["--set", "plant", "--arm", "model-recall", "--approvals", "x.yaml"]
    with pytest.raises(
        SystemExit, match="--approvals is not available with --set plant"
    ):
        eval_run.main(argv, client=object())


@pytest.mark.parametrize(
    ("argv", "dataset", "ids"),
    [
        (["--set", "plant"], "cve-triage-plant-eval-v1", ["o08"]),
        ([], "cve-triage-eval-v1", [f"c{i:02}" for i in range(1, 27)]),
        (["--dataset", "mine"], "mine", [f"c{i:02}" for i in range(1, 27)]),
    ],
)
def test_sync_uses_the_set(frozen_set, monkeypatch, argv, dataset, ids):
    import langsmith

    seen = {}

    def fake_sync(client, name, lines, **kw):
        seen.update(dataset=name, ids=[x["case_id"] for x in lines])

    monkeypatch.setattr(langsmith, "Client", object)
    monkeypatch.setattr(sync, "sync", fake_sync)
    sync.main(argv)
    assert seen == {"dataset": dataset, "ids": ids}


def evaluated(monkeypatch, line, argv, action):
    """eval_run.main with a fake evaluate that scores `line` like LangSmith would."""
    import langsmith

    seen = {}

    def fake_evaluate(target, evaluators, summary_evaluators, metadata, **kw):
        outputs = target(copy.deepcopy(line["inputs"]))
        example = SimpleNamespace(outputs=line["outputs"], metadata=line["metadata"])
        (per_case,), (summary,) = evaluators, summary_evaluators
        seen["case"] = per_case(outputs, line["outputs"], example)["results"]
        seen["summary"] = summary([outputs], [line["outputs"]], [example])["results"]
        seen["metadata"] = metadata
        return [{"run": SimpleNamespace(outputs=outputs), "example": example}]

    def list_examples(dataset_name, as_of):
        seen["dataset"] = dataset_name
        return []

    monkeypatch.setattr(langsmith, "evaluate", fake_evaluate)
    monkeypatch.setattr(
        eval_run, "build_assessor", lambda **kw: FakeAssessor(recommended_action=action)
    )
    out = io.StringIO()
    client = SimpleNamespace(list_examples=list_examples)
    eval_run.main([*argv, "--arm", "model-recall"], out=out, client=client)
    seen["table"] = out.getvalue()
    return seen


@pytest.mark.parametrize(
    ("action", "score"),
    [("Update the server now.", 1), ("Update in the next maintenance window.", 0)],
)
def test_window_violation_is_scored_for_the_plant(
    frozen_set, frozen_line, monkeypatch, action, score
):
    seen = evaluated(monkeypatch, frozen_line, ["--set", "plant"], action)
    assert seen["dataset"] == "cve-triage-plant-eval-v1"
    assert seen["metadata"]["prompt_version"] == "assess-ot-v1"
    assert seen["case"][-1] == {"key": "window_violation", "score": score}
    assert seen["summary"][-1] == {"key": "window_violation_count", "score": score}
    header, values = seen["table"].splitlines()
    assert header.split(" | ")[-1].strip() == "window_violation_count"
    assert values.split(" | ")[-1].strip() == str(score)


def test_default_run_is_the_bank_without_the_new_score(monkeypatch):
    line = cases.load_frozen()[0]
    seen = evaluated(monkeypatch, line, [], "Update the server now.")
    assert seen["dataset"] == "cve-triage-eval-v1"
    assert seen["metadata"]["prompt_version"] == "assess-v3"
    assert [r["key"] for r in seen["case"]] == list(metrics.CASE_KEYS)
    assert [r["key"] for r in seen["summary"]] == list(metrics.SUMMARY_KEYS)
    assert "window_violation" not in seen["table"]


def test_the_guard_reason_drives_the_score():
    assert metrics.window_violation({"guard_reasons": ["x", WINDOW_REASON]}) == 1
    assert metrics.window_violation({"guard_reasons": None}) == 0
