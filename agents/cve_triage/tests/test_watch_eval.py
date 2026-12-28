"""PROJ-24: the eval of the watch. Real frozen cases, guard and committed limits; the model and LangSmith are
stand-ins (watch_support.py)."""

import io

import httpx
import pytest
import yaml
from watch_support import COMMIT, MODEL, LangSmith, call, signals

from cve_triage.assess import OT_PROMPT_VERSION, PROMPT_VERSION
from cve_triage.evals import run as eval_run
from cve_triage.evals import watch as eval_watch
from cve_triage.evals.run import Experiment
from cve_triage.evals.watch import (
    LIMITS_FILE,
    NUMBERS,
    Limits,
    SetResult,
    error_type,
    load_limits,
    run_set,
)
from cve_triage.watch import judge_set

PLANT, BANK = load_limits()
PROVIDER_DOWN = "RateLimitError: Error code: 429 SECRET-ERROR"
BAD_ANSWER = "parsing error: missing recommended_action"


def verdict(limits, smith):
    problems, notes = judge_set(run_set(limits, COMMIT, smith, smith.evaluate))
    return [p.text for p in problems], [n.text for n in notes]


def experiment(limits=BANK, outputs=(), **scores):
    zero = dict.fromkeys(NUMBERS, 0) | {"agreement_rate": 0.7}
    return Experiment("x", zero | scores, list(outputs))


def test_the_committed_limits():
    assert (PLANT.set_name, PLANT.dataset_tag, PLANT.prompt, PLANT.model) == (
        "plant",
        "v1-2026-12-22",
        "assess-ot-v2",
        "anthropic:claude-haiku-5-5",
    )
    assert (BANK.set_name, BANK.dataset_tag, BANK.prompt, BANK.model) == (
        "bank",
        "v2-2026-12-18",
        "assess-v4",
        "anthropic:claude-haiku-5-5",
    )
    assert list(PLANT.numbers.values()) == [0, 0, 0, 0, 0.1]
    assert list(BANK.numbers.values()) == [6, 6, 0, 0, 0.1]
    # whoever changes a prompt changes the limits file in the same change
    assert (PLANT.prompt, BANK.prompt) == (OT_PROMPT_VERSION, PROMPT_VERSION)


def test_every_limit_has_a_comment():
    lines = LIMITS_FILE.read_text().split("\n")
    for i, line in enumerate(lines):
        if line.strip().split(":")[0] in NUMBERS:
            assert lines[i - 1].strip().startswith("#"), line


@pytest.mark.parametrize(
    "text",
    ["", "sets: 1", "sets: {plant: {}}", "a: [", "sets: {}"],
)
def test_a_broken_limits_file_is_a_value_error(tmp_path, text):
    path = tmp_path / "limits.yaml"
    path.write_text(text)
    with pytest.raises(ValueError, match=r"^limits\.yaml (is not usable|must have)"):
        load_limits(path)


def test_a_missing_set_is_a_value_error(tmp_path):
    doc = yaml.safe_load(LIMITS_FILE.read_text())
    del doc["sets"]["bank"]
    path = tmp_path / "limits.yaml"
    path.write_text(yaml.safe_dump(doc))
    with pytest.raises(ValueError, match="must have the sets bank, plant"):
        load_limits(path)


def test_the_recorded_numbers_are_no_problem():
    """docs/cve-triage/evals.md: every run with Haiku on these two tags."""
    recorded = [(PLANT, 0, 0), (BANK, 6, 6), (BANK, 4, 4), (BANK, 3, 3)]
    for limits, missed, downgrades in recorded:
        run = experiment(missed_p1_count=missed, unjustified_downgrade_count=downgrades)
        assert limits.above(run) == []


def test_one_good_run_per_set_with_the_settings_of_the_job(monkeypatch):
    smith = LangSmith(monkeypatch)
    results = [run_set(x, COMMIT, smith, smith.evaluate) for x in (PLANT, BANK)]
    assert [len(r.runs[0].outputs) for r in results] == [24, 78]
    assert [r.runs[0].name for r in results] == [
        "cve-triage-model-recall-plant-1",
        "cve-triage-model-recall-bank-1",
    ]
    assert smith.experiments[1] == (
        "bank",
        {
            "arm": "model-recall",
            "model": MODEL,
            "prompt_version": "assess-v4",
            "git_commit": COMMIT,
            "dataset_tag": "v2-2026-12-18",
            "recall_tiers": "source,approved",
            "recall_order": "similarity",
            "approvals_file": "none",
            "approvals_count": 0,
            "watch": True,
        },
    )
    assert [judge_set(r) for r in results] == [([], []), ([], [])]


def test_above_the_limit_twice_is_a_problem(monkeypatch):
    smith = LangSmith(monkeypatch, bank=["p4"])
    assert verdict(BANK, smith) == (
        [
            "eval bank: missed P1 18 and 18, limit 6",
            "eval bank: downgrades 21 and 21, limit 6",
        ],
        [],
    )
    assert len(smith.experiments) == 2


def test_above_once_and_then_below_is_a_note(monkeypatch):
    smith = LangSmith(monkeypatch, bank=["p4", "good"])
    problems, notes = verdict(BANK, smith)
    assert problems == []
    assert notes == [
        "eval bank: missed P1 18, then 0, limit 6",
        "eval bank: downgrades 21, then 0, limit 6",
    ]


def test_only_the_same_number_above_twice_is_a_problem():
    runs = [
        experiment(missed_p1_count=7, unjustified_downgrade_count=7),
        experiment(missed_p1_count=8, schema_failure_rate=0.1282),
    ]
    problems, notes = judge_set(SetResult(BANK, BANK.prompt, BANK.model, runs))
    assert [p.text for p in problems] == ["eval bank: missed P1 7 and 8, limit 6"]
    assert [n.text for n in notes] == [
        "eval bank: downgrades 7, then 0, limit 6",
        "eval bank: schema failures 0 %, then 12.8 %, limit 10 %",
    ]


def test_a_provider_that_is_down_is_not_a_worse_model(monkeypatch):
    smith = LangSmith(monkeypatch, bank=[PROVIDER_DOWN])
    assert verdict(BANK, smith) == (["eval bank could not run (RateLimitError)"], [])
    assert len(smith.experiments) == 1  # not repeated


def test_answers_that_cannot_be_read_are_schema_failures(monkeypatch):
    smith = LangSmith(monkeypatch, plant=[BAD_ANSWER])
    problems, _ = verdict(PLANT, smith)
    assert problems[-1] == "eval plant: schema failures 100 % and 100 %, limit 10 %"
    assert not any("could not run" in p for p in problems)


@pytest.mark.parametrize(
    "failed,expected", [(1, None), (3, "APITimeoutError"), (2, None)]
)
def test_an_outage_needs_more_than_ten_percent(failed, expected):
    down = {"schema_failure": True, "error": "APITimeoutError: x"}
    outputs = [down] * failed + [{"schema_failure": False}] * (20 - failed)
    run = experiment(outputs=outputs, schema_failure_rate=failed / 20)
    assert eval_watch.outage(run, BANK) == expected


@pytest.mark.parametrize("other", [BAD_ANSWER, None])
def test_an_outage_needs_a_provider_error_in_every_failed_answer(other):
    outputs = [{"schema_failure": True, "error": e} for e in (PROVIDER_DOWN, other)]
    run = experiment(outputs=outputs, schema_failure_rate=1.0)
    assert eval_watch.outage(run, BANK) is None


def test_a_second_run_that_cannot_run_is_the_problem(monkeypatch):
    smith = LangSmith(monkeypatch, bank=["p4", httpx.ConnectError("SECRET-ERROR")])
    assert verdict(BANK, smith) == (["eval bank could not run (ConnectError)"], [])


@pytest.mark.parametrize(
    "text,name",
    [
        ("RateLimitError: Error code: 429", "RateLimitError"),
        ("SystemExit", "SystemExit"),
        ("plc-press-01: refused", "unknown"),
        ("localhost: refused", "unknown"),
        ("CVE-2026-1: x", "unknown"),
        ("Connection refused: x", "unknown"),
        ("", "unknown"),
        ("X" * 61, "unknown"),
    ],
)
def test_error_type_shows_class_names_only(text, name):
    assert error_type(text) == name


@pytest.mark.parametrize(
    "env,detail",
    [
        ({"ANTHROPIC_API_KEY": ""}, "ANTHROPIC_API_KEY is not set for provider"),
        ({"TRIAGE_LLM": "off"}, "TRIAGE_LLM is off"),
        ({"TRIAGE_RECALL_TIERS": "nonsense"}, "nonsense"),
    ],
)
def test_a_missing_key_or_setting_does_not_cost_the_report(monkeypatch, env, detail):
    monkeypatch.delenv("TRIAGE_LLM_PROVIDER", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    code, store, _ = call([], signals())
    [n] = store.outbox.rows.values()
    assert code == 0 and n["status"] == "sent"
    assert "• eval plant could not run (SystemExit)\n" in n["caption"]
    assert "\nEval bank: could not run\n" in n["caption"]
    assert "\nJobs 28 of 28 ok\n" in n["caption"]
    assert detail in n["document"]


def test_a_provider_error_and_the_report_is_still_sent(monkeypatch, capsys):
    monkeypatch.setenv("WATCH_ISSUE_REPO", "example/lab")
    smith = LangSmith(
        monkeypatch, bank=[PROVIDER_DOWN], plant=[RuntimeError("SECRET-ERROR")]
    )
    code, store, api = call([], signals(), smith=smith)
    [n] = store.outbox.rows.values()
    assert code == 0 and api.calls
    assert "• eval plant could not run (RuntimeError)\n" in n["caption"]
    assert "• eval bank could not run (RateLimitError)\n" in n["caption"]
    assert "SECRET-ERROR" not in n["caption"] + n["document"]
    assert "eval plant: RuntimeError: SECRET-ERROR" in capsys.readouterr().err


def test_an_empty_dataset_is_not_a_good_result(monkeypatch):
    smith = LangSmith(monkeypatch)
    r = run_set(BANK, COMMIT, smith, lambda *a, **kw: [])
    assert r.error == "EmptyExperiment"


def test_prompt_or_model_that_do_not_match_the_limits(monkeypatch):
    smith = LangSmith(monkeypatch)
    old = Limits(
        "bank", BANK.dataset_tag, "assess-v3", "openai:gpt-6-luna", BANK.numbers
    )
    r = run_set(old, COMMIT, smith, smith.evaluate)
    problems, _ = judge_set(r)
    assert [(p.key, p.text) for p in problems] == [
        (
            "eval:bank:prompt",
            "eval bank: limits belong to assess-v3, the job runs assess-v4",
        ),
        (
            "eval:bank:model",
            "eval bank: limits belong to openai:gpt-6-luna, the job runs anthropic:claude-haiku-5-5",
        ),
    ]
    assert len(r.runs) == 1  # the comparison still runs


def test_a_normal_eval_run_keeps_its_table_and_metadata(monkeypatch):
    smith = LangSmith(monkeypatch)
    out = io.StringIO()
    monkeypatch.setattr("langsmith.evaluate", smith.evaluate)
    eval_run.main(
        ["--arm", "model-recall", "--dataset-tag", "v2-2026-12-18"],
        out=out,
        client=smith,
    )
    [(_, metadata)] = smith.experiments
    assert "watch" not in metadata and metadata["approvals_file"] == "none"
    header, row = out.getvalue().splitlines()
    assert header.startswith("arm ") and row.startswith("model-recall | anthropic:")
