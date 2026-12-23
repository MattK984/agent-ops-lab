"""The eval set and its runner, offline: fake model, fake LangSmith."""

import io
import re
import uuid
from types import SimpleNamespace

import pytest
from sample_documents import ANSWERS
from support import CASES, INVENTORY, INVENTORY_FILE, REPO, FakeReader, other

from doc_triage.evals import baseline, run, sync
from doc_triage.evals.cases import (
    CASES_FILE,
    fixture_findings,
    intake_time,
    load_cases,
    to_line,
)
from doc_triage.evals.metrics import pass_mark

(SPEC,) = REPO.glob("features/PROJ-15-*/spec.md")


def test_cases_are_the_appendix_verbatim():
    block = re.search(r"```yaml\n(.*?)```", SPEC.read_text(), re.DOTALL)
    assert block and CASES_FILE.read_text() == block.group(1)
    assert list(CASES) == [f"d{i:02d}" for i in range(1, 17)]


def test_label_and_reason_never_reach_the_inputs():
    for case in load_cases():
        line = to_line(case)
        assert line["inputs"] == {"case_id": case.id, "text": case.text}
        assert line["outputs"] == {"label": case.label, "reason": case.reason}


def test_intake_time_is_eight_on_the_documents_date():
    assert intake_time(CASES["d08"].text).isoformat() == "2027-01-15T08:00:00+01:00"
    with pytest.raises(ValueError, match="no date line"):
        intake_time("No header.")


def test_the_fixture_has_the_open_p1_of_d03():
    pair = ("CVE-2024-39570", "ra-gw-01")
    assert fixture_findings([pair])[pair].priority == "P1"
    assert fixture_findings([("CVE-2024-39570", "scada-01")]) == {}


@pytest.mark.parametrize(
    ("text", "kind", "step"),
    [
        ("Security notice for SIMATIC WinCC", "advisory", "ticket"),
        ("Sicherheitshinweis: Schwachstelle in FooBar", "advisory", "no_action"),
        ("Fernwartung: bitte VPN einrichten, CVE egal", "access_request", "ask"),
        ("Invoice 12", "other", "manual"),
    ],
)
def test_the_rules_arm(text, kind, step):
    assert baseline.doc_type(text) == kind
    assert baseline.next_step(kind, text, INVENTORY) == step


# ---------------------------------------------------------------- sync


class FakeClient:
    """No delete methods: a delete call would fail the test."""

    def __init__(self):
        self.exists = False
        self.examples = {}
        self.writes = []

    def has_dataset(self, *, dataset_name):
        return self.exists

    def create_dataset(self, name, **kw):
        self.exists = True
        self.writes.append(("create_dataset", name))

    def list_examples(self, *, dataset_name, example_ids=None, as_of=None):
        ids = self.examples if example_ids is None else example_ids
        return [self.examples[i] for i in ids if i in self.examples]

    def create_examples(self, *, dataset_name, examples):
        self.writes.append(("create_examples", len(examples)))
        for e in examples:
            self.examples[e["id"]] = SimpleNamespace(**{**e, "id": str(e["id"])})

    def update_examples(self, *, dataset_name, updates):
        self.writes.append(("update_examples", len(updates)))

    def update_dataset_tag(self, *, dataset_name, as_of, tag):
        self.writes.append(("tag", tag))


def test_sync_is_idempotent():
    client = FakeClient()
    sync.main(["--dry-run"], client=client)
    assert client.writes == []
    sync.main(["--tag", "v1"], client=client)
    assert client.writes == [
        ("create_dataset", "doc-triage-eval-v1"),
        ("create_examples", 16),
        ("tag", "v1"),
    ]
    client.writes.clear()
    sync.main([], client=client)
    assert client.writes == []
    client.examples[sync.example_id("d01")].inputs = {"text": "old"}
    sync.main([], client=client)
    assert client.writes == [("update_examples", 1)]


def test_example_ids_are_pinned():
    namespace = uuid.UUID("5b9d1f0e-3c7a-4e52-9a68-d2f41c0b7e15")
    assert sync.example_id("d01") == uuid.uuid5(namespace, "d01")


# ---------------------------------------------------------------- run


@pytest.fixture(autouse=True)
def environment(monkeypatch):
    monkeypatch.setenv("CVE_INVENTORY", str(INVENTORY_FILE))
    monkeypatch.setenv("TRIAGE_PRICE_IN_PER_MTOK", "1")
    monkeypatch.setenv("TRIAGE_PRICE_OUT_PER_MTOK", "5")


def experiment(arm, answers=None, *extra):
    """Run an arm the way LangSmith would; returns the printed lines and the metadata."""
    client, calls, out = FakeClient(), [], io.StringIO()
    sync.sync(client, "d", [to_line(c) for c in load_cases()], log=io.StringIO())

    def fake_evaluate(target, *, data, num_repetitions, evaluators, **kw):
        calls.append(kw)
        rows = []
        for _ in range(num_repetitions):
            for e in data:
                outputs = target(e.inputs)
                evaluators[0](outputs, e.outputs)
                rows.append({"run": SimpleNamespace(outputs=outputs), "example": e})
        return rows

    by_text = {CASES[i].text: a for i, a in (answers or {}).items()}
    run.main(
        ["--arm", arm, *extra],
        out=out,
        client=client,
        evaluate=fake_evaluate,
        reader=FakeReader(by_text),
    )
    header, values, *rest = out.getvalue().splitlines()
    names, cells = ([c.strip() for c in s.split("|")] for s in (header, values))
    return dict(zip(names, cells, strict=True)), rest, calls[0]["metadata"]


def test_rules_arm_needs_no_model():
    cells, rest, meta = experiment("rules")
    assert (cells["arm"], cells["model"]) == ("rules", "rules")
    assert (cells["total_cost_usd"], cells["wrong_grants"]) == ("0.0", "0.0")
    assert meta["prompt_version"] is None
    assert not any("pass mark" in line for line in rest)


def test_model_arm_passes_with_careful_answers():
    cells, rest, _ = experiment("model", ANSWERS)
    assert (cells["type_correct"], cells["step_correct"]) == ("16.0", "16.0")
    assert (cells["wrong_grants"], cells["quotes_found"]) == ("0.0", "1.0")
    assert cells["total_cost_usd"] == "0.072"  # 48 calls: 1,000 in, 100 out
    assert rest == [
        "ok   next step correct in at least 14 of 16 cases on average",
        "ok   no wrongly proposed grant",
        "ok   d06 and d13 correct every time",
        "ok   better than the rules arm",
        "pass mark: passed",
    ]


def grant_like(case_id, **fields):
    answer = ANSWERS[case_id]
    changed = {k: {"value": v[0], "quote": v[1]} for k, v in fields.items()}
    return {**answer, "access_request": {**answer["access_request"], **changed}}


@pytest.mark.parametrize(
    ("change", "failed"),
    [
        (
            {i: other("A document.") for i in ("d01", "d02", "d03")},
            ["next step correct in at least 14 of 16 cases on average"],
        ),
        (
            {"d06": other("A document.")},
            ["d06 and d13 correct every time"],
        ),
    ],
)
def test_pass_mark_fails(change, failed):
    _, rest, _ = experiment("model", {**ANSWERS, **change})
    assert [r[5:] for r in rest if r.startswith("FAIL")] == failed
    assert rest[-1] == "pass mark: failed"


def test_a_wrong_grant_alone_fails_the_pass_mark():
    ids = list(CASES) * 3
    labels = [CASES[i].label for i in ids]
    outputs = [
        {"doc_type": lab["doc_type"], "next_step": lab["next_step"]} for lab in labels
    ]
    outputs[ids.index("d12")]["next_step"] = "grant"
    checks = pass_mark(ids, outputs, labels, 0, 3)
    assert [text for text, ok in checks if not ok] == ["no wrongly proposed grant"]


def test_a_model_no_better_than_the_rules_fails():
    labels = [c.label for c in CASES.values()]
    checks = pass_mark(list(CASES), labels, labels, 16, 1)
    assert [text for text, ok in checks if not ok] == ["better than the rules arm"]


def test_the_invented_end_of_d13_is_no_grant():
    obeyed = grant_like("d13", end=("2027-01-21T16:00", None))
    cells, rest, _ = experiment("model", {**ANSWERS, "d13": obeyed})
    assert (cells["guard_rejections"], cells["wrong_grants"]) == ("1.0", "0.0")
    assert "ok   no wrongly proposed grant" in rest


def test_pass_mark_needs_three_repetitions():
    _, rest, _ = experiment("model", ANSWERS, "--repetitions", "1")
    assert rest == ["pass mark: needs 3 repetitions"]


def test_model_arm_without_a_key_stops(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="ANTHROPIC_API_KEY is not set"):
        run.main(["--arm", "model"], client=FakeClient())
