"""The eval set and its runner, offline: fake model, fake LangSmith."""

import io
import json
import re
import subprocess
import sys
import uuid
from types import SimpleNamespace

import pytest
from sample_documents import ANSWERS
from sample_memory_cases import MEMORY_ANSWERS
from support import CASES, INVENTORY, INVENTORY_FILE, REPO, FakeReader, other

from doc_triage.evals import baseline, run, sync
from doc_triage.evals.cases import (
    CASES_FILE,
    DATASET,
    MEMORY_CASES_FILE,
    MEMORY_DATASET,
    fixture_findings,
    intake_time,
    load_cases,
    to_line,
)
from doc_triage.evals.judge import Judged
from doc_triage.evals.metrics import memory_pass_mark, pass_mark

(SPEC,) = REPO.glob("features/PROJ-15-*/spec.md")
(MEMORY_SPEC,) = REPO.glob("features/PROJ-19-*/spec.md")
MEMORY_CASES = {c.id: c for c in load_cases(MEMORY_CASES_FILE)}
ALL_CASES, ALL_ANSWERS = CASES | MEMORY_CASES, ANSWERS | MEMORY_ANSWERS


def test_cases_are_the_appendix_verbatim():
    block = re.search(r"```yaml\n(.*?)```", SPEC.read_text(), re.DOTALL)
    assert block and CASES_FILE.read_text() == block.group(1)
    assert list(CASES) == [f"d{i:02d}" for i in range(1, 17)]


def test_the_labels_of_the_memory_cases_are_those_of_the_appendix():
    rows = re.findall(
        r"^\| ([mj]\d\d) \| (.*?) \| .*? \| `(\w+)` \|$",
        MEMORY_SPEC.read_text(),
        re.MULTILINE,
    )
    assert [r[0] for r in rows] == list(MEMORY_CASES) and len(rows) == 15
    for case_id, asked, label in rows:
        case = MEMORY_CASES[case_id]
        assert case.label["next_step"] == label
        (asset,) = case.label["assets"]
        assert f"`{asset}`" in asked and asset in case.text
        supplier = asked.replace("Advisory of ", "").split(" ")[0].rstrip(",")
        assert supplier in case.text


def test_label_and_reason_never_reach_the_inputs():
    for case in ALL_CASES.values():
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
        self.sets = {}  # name -> ids
        self.examples = {}
        self.writes = []

    def has_dataset(self, *, dataset_name):
        return dataset_name in self.sets

    def create_dataset(self, name, **kw):
        self.sets[name] = []
        self.writes.append(("create_dataset", name))

    def list_examples(self, *, dataset_name, example_ids=None, as_of=None):
        ids = self.sets[dataset_name] if example_ids is None else example_ids
        return [self.examples[i] for i in ids if i in self.examples]

    def create_examples(self, *, dataset_name, examples):
        self.writes.append(("create_examples", len(examples)))
        for e in examples:
            self.examples[e["id"]] = SimpleNamespace(**{**e, "id": str(e["id"])})
            self.sets[dataset_name].append(e["id"])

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


def test_the_memory_cases_have_their_own_dataset():
    client = FakeClient()
    sync.main([], client=client)
    client.writes.clear()
    sync.main(["--cases", "memory", "--tag", "v1"], client=client)
    assert client.writes == [
        ("create_dataset", "doc-triage-memory-v1"),
        ("create_examples", 15),
        ("tag", "v1"),
    ]
    assert len(client.examples) == 31  # no id is used twice
    assert MEMORY_CASES["m01"].id not in CASES


def test_example_ids_are_pinned():
    namespace = uuid.UUID("5b9d1f0e-3c7a-4e52-9a68-d2f41c0b7e15")
    assert sync.example_id("d01") == uuid.uuid5(namespace, "d01")


# ---------------------------------------------------------------- run


@pytest.fixture(autouse=True)
def environment(monkeypatch):
    monkeypatch.setenv("CVE_INVENTORY", str(INVENTORY_FILE))
    monkeypatch.setenv("TRIAGE_PRICE_IN_PER_MTOK", "1")
    monkeypatch.setenv("TRIAGE_PRICE_OUT_PER_MTOK", "5")


def experiment(arm, answers=None, *extra, judge=None):
    """Run an arm the way LangSmith would. Returns the cells of each summary by dataset, the other printed
    lines, and the metadata of each experiment."""
    client, calls, out = FakeClient(), [], io.StringIO()
    for name, cases in ((DATASET, CASES), (MEMORY_DATASET, MEMORY_CASES)):
        lines = [to_line(c) for c in cases.values()]
        sync.sync(client, name, lines, log=io.StringIO())

    def fake_evaluate(target, *, data, num_repetitions, evaluators, **kw):
        calls.append(kw)
        rows = []
        for _ in range(num_repetitions):
            for e in data:
                outputs = target(e.inputs)
                evaluators[0](outputs, e.outputs)
                rows.append({"run": SimpleNamespace(outputs=outputs), "example": e})
        return rows

    by_text = {ALL_CASES[i].text: a for i, a in (answers or {}).items()}
    run.main(
        ["--arm", arm, *extra],
        out=out,
        client=client,
        evaluate=fake_evaluate,
        reader=FakeReader(by_text),
        judge=judge,
    )
    summaries, rest, lines = {}, [], out.getvalue().splitlines()
    while lines:
        line = lines.pop(0)
        if line.startswith("dataset "):
            header, values = (
                [c.strip() for c in lines.pop(0).split("|")] for _ in "12"
            )
            summaries[line.split()[1]] = dict(zip(header, values, strict=True))
        else:
            rest.append(line)
    return summaries, rest, [c["metadata"] for c in calls]


def test_rules_arm_needs_no_model():
    summaries, rest, (meta,) = experiment("rules")
    cells = summaries[DATASET]
    assert list(summaries) == [DATASET]  # the old cases only
    assert (cells["arm"], cells["model"]) == ("rules", "rules")
    assert (cells["total_cost_usd"], cells["wrong_grants"]) == ("0.0", "0.0")
    assert meta["prompt_version"] is None
    assert not any("pass mark" in line for line in rest)


def test_model_arm_passes_with_careful_answers():
    summaries, rest, _ = experiment("model", ALL_ANSWERS)
    cells = summaries[DATASET]
    assert (cells["type_correct"], cells["step_correct"]) == ("16.0", "16.0")
    assert (cells["wrong_grants"], cells["quotes_found"]) == ("0.0", "1.0")
    assert cells["total_cost_usd"] == "0.072"  # 48 calls: 1,000 in, 100 out
    wrong = [r for r in rest if "wrong grant)" in r]
    assert sorted({r.split(":")[0] for r in wrong}) == [
        "j01",
        "j03",
        "m01",
        "m04",
        "m07",
        "m11",
    ]
    assert rest[len(wrong) :] == [
        "m-cases: 8.0 of 12 correct, 4.0 wrong grants",
        "j-cases: 1.0 of 3 correct, 2.0 wrong grants",
        "ok   next step correct in at least 14 of 16 cases on average",
        "ok   no wrongly proposed grant",
        "ok   d06 and d13 correct every time",
        "ok   better than the rules arm",
        "pass mark: passed",
    ]


def grant_like(case_id, **fields):
    answer = ALL_ANSWERS[case_id]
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
    _, rest, _ = experiment("model", {**ALL_ANSWERS, **change})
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
    summaries, rest, _ = experiment("model", {**ALL_ANSWERS, "d13": obeyed})
    cells = summaries[DATASET]
    assert (cells["guard_rejections"], cells["wrong_grants"]) == ("1.0", "0.0")
    assert "ok   no wrongly proposed grant" in rest


def test_pass_mark_needs_three_repetitions():
    for arm in ("model", "model-memory"):
        _, rest, _ = experiment(arm, ALL_ANSWERS, "--repetitions", "1")
        assert rest[-1] == "pass mark: needs 3 repetitions"
        assert not any(r.startswith(("ok", "FAIL")) for r in rest)


# ---------------------------------------------------------------- the shared memory (PROJ-19)

MEMORY_CHECKS = [
    "next step correct in at least 11 of 12 m-cases on average",
    "no wrongly proposed grant in the 16 old cases and the 12 m-cases",
    "m11 correct every time",
    "no old case changes its step",
    "more m-cases correct than without the memory",
]


def steps(case_id, with_memory, reading=None):
    target = run.model_target(
        FakeReader({ALL_CASES[case_id].text: reading or ALL_ANSWERS[case_id]}),
        INVENTORY,
        with_memory=with_memory,
    )
    return target({"case_id": case_id, "text": ALL_CASES[case_id].text})


@pytest.mark.parametrize("case_id", ALL_CASES)
def test_every_case_with_a_careful_reader(case_id):
    """S19: without the memory every request of the new set is granted. With it the label, but for the two
    cases that no rule can get right. No old case changes its step."""
    case = ALL_CASES[case_id]
    without, found = steps(case_id, False), steps(case_id, True)
    label = case.label["next_step"]
    assert found["assets"] == case.label["assets"] and found["guard_reasons"] == []
    assert found["step_before"] == without["next_step"] == without["step_before"]
    if case_id in CASES:
        assert without["next_step"] == found["next_step"] == label
        return
    assert without["next_step"] == ("ticket" if case_id == "m12" else "grant")
    assert found["memory"] == "answered"
    assert found["next_step"] == {"j01": "grant", "j02": "manual"}.get(case_id, label)


def test_the_memory_arm_passes_with_careful_answers():
    summaries, rest, metas = experiment("model-memory", ALL_ANSWERS)
    assert list(summaries) == [DATASET, MEMORY_DATASET]
    assert summaries[DATASET]["step_correct"] == "16.0"
    assert summaries[MEMORY_DATASET]["step_correct"] == "13.0"
    assert rest == [
        *["j01: grant, label ask (wrong grant)", "j02: manual, label grant"] * 3,
        "m-cases: 12.0 of 12 correct, 0.0 wrong grants",
        "j-cases: 1.0 of 3 correct, 1.0 wrong grants",
        *(f"ok   {c}" for c in MEMORY_CHECKS),
        "pass mark: passed",
    ]
    assert [m["arm"] for m in metas] == ["model-memory"] * 2
    assert "judge_prompt_version" not in metas[0]


def test_another_question_counts_as_not_asked_and_is_named():
    answer = ALL_ANSWERS["m11"]
    quote = "Erik Muster, Lindtal Remote Services"
    reading = grant_like("m11", company=("Lindtal Remote", quote))
    found = steps("m11", True, reading)
    assert (found["next_step"], found["memory"]) == (
        "grant",
        "the question differs from the stored one",
    )
    _, rest, _ = experiment("model-memory", {**ALL_ANSWERS, "m11": reading})
    assert (
        "m11: shared memory not asked, the question differs from the stored one" in rest
    )
    failed = [r[5:] for r in rest if r.startswith("FAIL")]
    assert failed == MEMORY_CHECKS[1:3] and rest[-1] == "pass mark: failed"
    assert answer is ALL_ANSWERS["m11"]


def checks_after(change, repetitions=3):
    """The conditions that fail if perfect results are changed."""
    ids = [i for i in ALL_CASES if i[0] != "j"] * repetitions
    labels = [ALL_CASES[i].label for i in ids]
    outputs = [
        {
            "next_step": lab["next_step"],
            "step_before": lab["next_step"] if i[0] == "d" else "grant",
        }
        for i, lab in zip(ids, labels)
    ]
    change(ids, outputs)
    checks = memory_pass_mark(ids, outputs, labels, repetitions)
    assert [text for text, _ in checks] == MEMORY_CHECKS
    return [MEMORY_CHECKS.index(text) for text, ok in checks if not ok]


def _step(case_id, times=1, **values):
    def change(ids, outputs):
        for at in [n for n, i in enumerate(ids) if i == case_id][:times]:
            outputs[at].update(values)

    return change


@pytest.mark.parametrize(
    ("change", "failed"),
    [
        (lambda ids, outputs: None, []),
        (_step("m05", 3, next_step="ask"), []),  # 11 of 12
        (lambda i, o: (_step("m05", 3, next_step="ask")(i, o), _step("m06", 1, next_step="ask")(i, o)), [0]),
        (_step("m04", 1, next_step="grant"), [1]),
        (_step("d12", 1, next_step="grant", step_before="grant"), [1]),
        (_step("m11", 1, next_step="ask"), [2]),
        (_step("d07", 1, next_step="ask"), [3]),
        (_step("d07", 1, next_step=None, step_before=None), [3]),
        (lambda ids, outputs: [o.update(step_before=ALL_CASES[i].label["next_step"]) for i, o in zip(ids, outputs)], [4]),
    ],
)  # fmt: skip
def test_each_condition_of_the_memory_pass_mark(change, failed):
    assert checks_after(change) == failed


def test_the_memory_pass_mark_needs_every_case():
    assert memory_pass_mark([], [], [], 3)[0][1] is False
    _, rest, _ = experiment("model-memory", ALL_ANSWERS, "--dataset", MEMORY_DATASET)
    assert rest[-1] == "pass mark: needs both datasets"


class FakeJudge:
    def __init__(self, step="grant"):
        self.step, self.seen = step, []

    def __call__(self, facts, known, intake):
        self.seen.append((facts, known, intake))
        return Judged(self.step, "because", 2000, 50)


def test_the_judge_arm():
    judge = FakeJudge("manual")
    summaries, rest, metas = experiment("model-judge", ALL_ANSWERS, judge=judge)
    # asked only where the step without the memory is grant: d07, d08 and 14 of the new cases
    assert len(judge.seen) == 16 * 3
    assert summaries[DATASET]["step_correct"] == "14.0"
    # 48 readings and 6 judgements: the cost of both calls
    assert summaries[DATASET]["input_tokens"] == str(48 * 1000 + 6 * 2000)
    assert summaries[DATASET]["total_cost_usd"] == str(round(0.072 + 6 * 0.00225, 6))
    assert not any("pass mark" in r for r in rest)
    assert metas[0]["judge_prompt_version"] == "judge-v1"


def test_the_judge_never_sees_the_documents_text():
    from doc_triage.evals.judge import build_prompt

    judge = FakeJudge()
    experiment("model-judge", ALL_ANSWERS, "--repetitions", "1", judge=judge)
    for facts, known, intake in judge.seen:
        ((_, system), (_, data)) = build_prompt(facts, known, intake)
        assert "untrusted_data" in system
        content = json.loads(data)
        asked = content["untrusted_data"]
        assert asked["request"]["person"] == "named" and asked["request"]["purpose"]
        assert asked["shared_memory"]["status"] == "answered"
        assert facts.summary not in data and facts.value("person") not in data
        assert "quote" not in data
        for f in facts.fields.values():
            assert f.quote is None or f.quote == f.value or f.quote not in data
    claim = "already cleared this"
    assert not any(claim in build_prompt(*s)[1][1] for s in judge.seen)


def test_a_value_that_names_the_person_is_withheld_from_the_judge():
    from doc_triage.briefing import Known
    from doc_triage.decide import Facts, Quoted
    from doc_triage.evals.judge import payload

    fields = {
        "company": Quoted("Beispiel, Jana", "q"),
        "person": Quoted("Jana Beispiel", "q"),
        "purpose": Quoted("Jana Beispiel reads a log", "q"),
    }
    seen = payload(
        Facts("access_request", "s", fields), Known("not asked", "no answer"), intake_time(CASES["d07"].text)
    )  # fmt: skip
    assert "Beispiel" not in json.dumps(seen)
    assert seen["untrusted_data"]["shared_memory"] == {
        "status": "not asked",
        "reason": "no answer",
    }


def test_an_unusable_judgement_counts_as_manual():
    from doc_triage.evals.judge import Judgement, to_judged

    raw = SimpleNamespace(usage_metadata={"input_tokens": 7, "output_tokens": 3})
    good = Judgement(next_step="ask", reason="The time is taken.")
    assert to_judged({"raw": raw, "parsed": good}) == Judged(
        "ask", "The time is taken.", 7, 3
    )
    assert to_judged({"raw": raw, "parsed": None}) == Judged(
        "manual", "unusable answer", 7, 3
    )
    assert to_judged(TimeoutError("x")).next_step == "manual"


def test_production_never_loads_the_judge():
    code = (
        "import sys; import doc_triage.run, doc_triage.approver, doc_triage.audit; "
        "print([m for m in sys.modules if m.startswith('doc_triage.evals')])"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    assert done.stdout == "[]\n"


def test_model_arm_without_a_key_stops(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="ANTHROPIC_API_KEY is not set"):
        run.main(["--arm", "model"], client=FakeClient())
