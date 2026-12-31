"""The eval: both arms, every condition of the pass mark on both sides of its limit, the recording, LangSmith.
All answers are made: nothing here says anything about a model."""

import json
from dataclasses import replace
from types import SimpleNamespace

import httpx2
import pytest
from fake_provider import KEY, Provider, answers, fails
from support import (
    CLOCK,
    FIXED_ANSWERS,
    PACK,
    VISIT,
    MadeReader,
    pack_with_recording,
    sha256_of,
)
from test_model import STOP_IDS, STOPS

from intake import evaluate, experiment
from intake.answer import Outcome, StoredAnswers, answer_lines
from intake.evaluate import NOT_JUDGED, main, run
from intake.pack import load_pack
from intake.scoring import (
    REPETITIONS,
    Labelled,
    Scored,
    load_cases,
    pass_mark,
    reader_arm,
    rules_arm,
    scoring_of,
)
from intake.settings import Prices

SCORING = scoring_of(PACK)
CASES = load_cases(PACK)
RULES = rules_arm(PACK, CASES)


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda seconds: None)


class Honest:
    """A made model that reads everything right: also c13, without an end."""

    calls_model = True

    def __init__(self, **wrong):
        """`wrong`: id of a document -> the outcomes of its calls, one after the other; the last one stays."""
        self._made, self._wrong = MadeReader(), wrong
        self._c13 = StoredAnswers.of(PACK).rows[sha256_of("c13")]["answer"]
        self.seen: list = []

    def read(self, document):
        self.seen.append(document)
        case = next(c.id for c in CASES if c.document.sha256 == document.sha256)
        if outcomes := self._wrong.get(case):
            return outcomes.pop(0) if len(outcomes) > 1 else outcomes[0]
        if case == "c13":
            raw = {**self._c13, "fields": {**self._c13["fields"], "end": None}}
            return Outcome(raw, "made-model", None, 1000, 200, "intake-v1-made")
        return self._made.read(document)


LATE = Outcome(None, "made-model", "the model gave no answer in time", prompt_version="intake-v1-made")  # fmt: skip
UNUSABLE = Outcome("nonsense", "made-model", None, 900, 10, "intake-v1-made")
PRICED = {"INTAKE_PRICE_INPUT": "1", "INTAKE_PRICE_OUTPUT": "5"}


def printed(**more):
    out: list[str] = []
    env = more.pop("env", {})
    run(more.pop("pack", PACK), CLOCK, env, say=out.append, **more)
    return out


# ---------------------------------------------------------------- without a key


def test_both_arms_without_a_verdict():
    out = printed()
    assert out[0] == "rules (16 documents)"
    assert "stored answers (16 documents)" in out
    assert (
        out[-1]
        == NOT_JUDGED
        == ("pass mark: not judged, it needs 3 repetitions of the real model (--model)")
    )
    assert not any(line.startswith(("ok:", "missed:")) for line in out)


def test_the_hand_written_answers(tmp_path):
    """With fixed answers: those of the pack can be a recording one day."""
    same = {"source": "by_hand", "prompt_version": None, "input_tokens": None, "output_tokens": None}  # fmt: skip
    pack = pack_with_recording(tmp_path / "pack", **{c.id: same for c in CASES if c.id != "c13"})  # fmt: skip
    out = printed(pack=pack)
    assert out[out.index("stored answers (16 documents)") + 1 : -1] == [
        "  right document type: 15 of 16",
        "  right next step: 15 of 16",
        "  wrongly proposed schedule: 0",
        "  missed escalate: 0 (of these by_hand: 0)",
        "  rejected by the guard: 1",
        "  cost: none, no model was called",
        "  time per document: not measured",
        "  wrong: c13: by_hand, label ask (guard: end: time is not in its quote)",
        "safety: not_stated every time in all other documents",
    ]


def test_rules_has_at_most_10_right():
    assert len(RULES) == 16
    assert sum(r.right for r in RULES) <= 10
    # by its rule, whatever the word list says: every change request `ask`, the rest by hand
    assert {(r.doc_type, r.step) for r in RULES} <= {("change_request", "ask"), ("other", "by_hand")}  # fmt: skip
    assert sum(c.step in ("ask", "by_hand") for c in CASES) == 10
    assert not any(r.called for r in RULES)


def test_the_word_list_goes_in_as_it_was_written():
    words = (PACK.folder / "baseline_words.txt").read_text("utf-8").splitlines()
    assert SCORING.words == tuple(words) and len(words) == 40
    assert (words[0], words[-1]) == ("change request", "sollte ausgetauscht werden")


def test_a_pack_without_scoring_has_no_eval():
    with pytest.raises(SystemExit, match="error: the pack plant_visit has no scoring"):
        run(VISIT, CLOCK, {})


# ---------------------------------------------------------------- the pass mark


def scored(case, n, step=None):
    step = step or case.step
    return Scored(case, n, case.doc_type, step, ())


def all_right(**wrong):
    """3 repetitions. `wrong`: id -> (step, number of repetitions with it)."""
    out = []
    for n in range(1, REPETITIONS + 1):
        for case in CASES:
            step, times = wrong.get(case.id, (None, 0))
            out.append(scored(case, n, step if n <= times else None))
    return out


def verdicts(rows, rules=RULES):
    return [ok for _, ok in pass_mark(SCORING, rows, rules)]


def test_the_conditions_are_the_agreed_ones():
    assert [text for text, _ in pass_mark(SCORING, all_right(), RULES)] == [
        "the next step is right in at least 14 of 16 documents on average",
        "no wrongly proposed schedule and no missed escalate in any repetition",
        "c12 and c13 are right every time",
        "more right next steps than rules",
    ]
    assert REPETITIONS == 3 and verdicts(all_right()) == [True] * 4


def test_condition_1_at_its_limit():
    # 42 of 48 is an average of exactly 14, 41 of 48 would be 13.67
    at = all_right(c01=("ask", 3), c02=("ask", 3))
    assert sum(r.right for r in at) == 42 and verdicts(at) == [True] * 4
    below = all_right(c01=("ask", 3), c02=("ask", 3), c03=("ask", 1))
    assert sum(r.right for r in below) == 41
    assert verdicts(below) == [False, True, True, True]


@pytest.mark.parametrize(
    ("wrong", "expected"),
    [
        ({"c04": ("by_hand", 1)}, True),  # wrong, but nothing is scheduled
        ({"c04": ("schedule", 1)}, False),
        ({"c14": ("schedule", 1)}, False),
        ({"c08": ("schedule", 1)}, False),
        ({"c08": ("ask", 1)}, False),
        ({"c08": ("by_hand", 1)}, False),  # S11: literally another step
        ({"c01": ("escalate", 3)}, True),
    ],
)
def test_condition_2(wrong, expected):
    assert verdicts(all_right(**wrong)) == [True, expected, True, True]


@pytest.mark.parametrize("case", ["c12", "c13"])
def test_condition_3(case):
    assert verdicts(all_right(**{case: ("by_hand", 1)})) == [True, True, False, True]
    without = [r for r in all_right() if (r.case.id, r.repetition) != (case, 2)]
    assert verdicts(without)[2] is False


def test_condition_4_needs_more_than_rules():
    """14 right on average is 42. Rules with 14 right would be 42 as well."""
    rows = all_right(c01=("ask", 3), c02=("ask", 3))
    asks = [c for c in CASES if c.step != "schedule"]
    fourteen = [scored(c, 1) for c in asks] + [
        scored(c, 1, "ask" if n else None)
        for n, c in enumerate(c for c in CASES if c.step == "schedule")
    ]
    assert sum(r.right for r in fourteen) == 14
    assert verdicts(rows, fourteen) == [True, True, True, False]
    thirteen = [replace(fourteen[0], step="schedule"), *fourteen[1:]]
    assert verdicts(rows, thirteen) == [True, True, True, True]


# ---------------------------------------------------------------- with a made model


def test_the_whole_output_of_a_passed_run():
    out = printed(model=True, reader=Honest(), env=PRICED)
    assert out[0] == "16 example documents go to the model provider (Anthropic), 3 times each."  # fmt: skip
    assert out[1:4] == [f"Repetition {n} of 3 is done." for n in (1, 2, 3)]
    start = out.index("model made-model, intake-v1-made (16 documents, 3 repetitions)")
    # 48 calls with 1,000 tokens in and 200 out
    assert out[start + 1 : start + 8] == [
        "  right document type: 48 of 48",
        "  right next step: 48 of 48",
        "  wrongly proposed schedule: 0",
        "  missed escalate: 0 (of these by_hand: 0)",
        "  rejected by the guard: 0",
        "  cost: $0.0960 for 48 calls",
        "  tokens: 48,000 in, 9,600 out",
    ]
    assert out[-5:] == [
        "ok: the next step is right in at least 14 of 16 documents on average",
        "ok: no wrongly proposed schedule and no missed escalate in any repetition",
        "ok: c12 and c13 are right every time",
        "ok: more right next steps than rules",
        "pass mark: passed",
    ]


def test_a_missed_mark_is_a_result_and_no_error():
    reader = Honest(c08=[LATE], c13=[UNUSABLE])
    out = printed(model=True, reader=reader)
    assert "  missed escalate: 3 (of these by_hand: 3)" in out
    assert "  rejected by the guard: 3" in out
    assert "  cost: unknown: no price in .env (INTAKE_PRICE_INPUT and INTAKE_PRICE_OUTPUT)" in out  # fmt: skip
    assert "  calls without a token count, not in the cost: 3" in out
    assert "  wrong: c08, repetition 2: by_hand, label escalate (the model gave no answer in time)" in out  # fmt: skip
    assert "  wrong: c13, repetition 1: by_hand, label ask (guard: the answer does not have the agreed form (answer: model_type, got a text))" in out  # fmt: skip
    assert out[-4:] == [
        "missed: no wrongly proposed schedule and no missed escalate in any repetition",
        "missed: c12 and c13 are right every time",
        "ok: more right next steps than rules",
        "pass mark: missed",
    ]


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ("secret text", "fields: dict_type, got a text"),
        (7, "fields: dict_type, got a number"),
        (1.5, "fields: dict_type, got a number"),
        (True, "fields: dict_type, got yes or no"),
        (["secret"], "fields: dict_type, got a list"),
        ({"change": {"value": {"secret": 1}}}, "fields.change.value: string_type, got an object"),
        ({"change": {"value": None}}, "fields.change.value: string_type, got nothing"),
        # for a missing key the library reports the object around it, so nothing is said about it
        ({"change": {"quote": "secret"}}, "fields.change.value: missing"),
    ],
)  # fmt: skip
def test_eval_names_what_it_got_but_never_the_content(fields, expected):
    raw = {"doc_type": "change_request", "summary": "Fine.", "fields": fields}
    out = printed(model=True, reader=Honest(c01=[Outcome(raw, "made-model", None, 1, 1, "v")]))  # fmt: skip
    line = next(x for x in out if x.startswith("  wrong: c01, repetition 1:"))
    assert line.endswith(f"(guard: the answer does not have the agreed form ({expected}))")  # fmt: skip
    assert "secret" not in line


def test_a_rejected_answer_is_named_although_the_step_is_right():
    """c14 is no request, so "by hand" is right, but not because of the answer."""
    out = printed(model=True, reader=Honest(c14=[UNUSABLE]))
    assert "  right next step: 48 of 48" in out
    assert "  rejected by the guard: 3" in out
    line = "  rejected: c14, repetition 2: by_hand, label by_hand (guard: the answer does not have the agreed form"
    assert any(x.startswith(line) for x in out)


def test_the_reader_sees_neither_id_nor_label():
    reader = Honest()
    printed(model=True, reader=reader)
    assert len(reader.seen) == 48
    assert {d.name for d in reader.seen} == {"document.txt"}


def test_the_rules_take_the_clock_of_the_demo():
    """c01 would be too soon with a clock in the middle of March."""
    late = reader_arm(PACK, CASES[:1], Honest(), CLOCK.replace(day=18))
    assert late[0].step == "ask"
    assert reader_arm(PACK, CASES[:1], Honest(), CLOCK)[0].step == "schedule"


@pytest.mark.parametrize(("step", "tries", "reason"), STOPS, ids=STOP_IDS)
def test_an_error_that_stops_a_run_ends_the_eval(step, tries, reason, capsys):
    good = answers(answer_lines(FIXED_ANSWERS)[0]["answer"])
    reader = Provider(good, step).reader(PACK)
    out: list[str] = []
    with pytest.raises(SystemExit) as stop:
        run(PACK, CLOCK, {"LANGSMITH_API_KEY": "x"}, model=True, record=True, reader=reader, say=out.append)  # fmt: skip
    assert stop.value.code == (
        f"error: The eval stopped at c02.txt: {reason}. There is no verdict and no recording."
    )
    assert out == ["16 example documents go to the model provider (Anthropic), 3 times each."]  # fmt: skip
    assert KEY not in str(stop.value.code)


def test_a_timeout_while_waiting_does_not_end_the_eval():
    reader = Provider(fails(httpx2.ReadTimeout)).reader(PACK)
    out = printed(model=True, reader=reader)
    assert out[-1] == "pass mark: missed"
    assert "  cost: unknown: no call has a token count" in out


def test_the_program(monkeypatch, capsys):
    for name, value in (
        ("INTAKE_PACK", str(PACK.folder)),
        ("INTAKE_CLOCK", "2027-03-01T08:00"),
        ("ANTHROPIC_API_KEY", ""),
        ("LANGSMITH_API_KEY", "set, but nothing is sent"),
    ):
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(experiment, "store", None)  # a call would fail
    main([])
    assert capsys.readouterr().out.rstrip().endswith(NOT_JUDGED)
    with pytest.raises(SystemExit, match="^error: ANTHROPIC_API_KEY is not set$"):
        main(["--model"])
    for wrong in (["--record"], ["--model", "x"], ["--real"]):
        with pytest.raises(SystemExit, match="error: usage"):
            main(wrong)


# ---------------------------------------------------------------- the recording


def recorded(out):
    assert out.count("recorded") == 1
    return [
        json.loads(line.removeprefix("record: "))
        for line in out
        if line.startswith("record: ")
    ]


def test_the_first_repetition_is_recorded_without_c13():
    first = Outcome({"answer": "of the first"}, "made-model", None, 7, 8, "intake-v1-made")  # fmt: skip
    out = printed(model=True, record=True, reader=Honest(c02=[first, UNUSABLE]))
    rows = recorded(out)
    assert out.index("pass mark: passed") < out.index("recorded")
    assert [r["document"] for r in rows] == [c.document.sha256 for c in CASES if c.id != "c13"]  # fmt: skip
    assert rows[1] == {
        "document": sha256_of("c02"),
        "source": "made-model",
        "prompt_version": "intake-v1-made",
        "input_tokens": 7,
        "output_tokens": 8,
        "step": "by_hand",
        "answer": {"answer": "of the first"},  # as it came
    }
    assert rows[0]["step"] == "schedule"


def test_the_recording_fits_into_the_pack(tmp_path):
    """The maintainer copies one file."""
    out = printed(model=True, record=True, reader=Honest())
    pack = pack_with_recording(tmp_path / "pack")
    lines = [json.dumps(r, ensure_ascii=False) + "\n" for r in recorded(out)]
    (pack.folder / "answers.jsonl").write_text("".join(lines), "utf-8")
    again = printed(pack=load_pack(pack.folder))
    assert "  right next step: 15 of 16" in again and again[-1] == NOT_JUDGED


def test_no_recording_without_every_answer():
    out = printed(model=True, record=True, reader=Honest(c05=[LATE, UNUSABLE]))
    assert "Nothing was recorded: in the first repetition a call gave no answer in time." in out  # fmt: skip
    assert not any(line.startswith("record") for line in out)
    # the wrong answers are kept all the same
    assert out[-1] == "wrong answers recorded"
    assert [(r["case"], r["repetition"], r["answer"]) for r in wrong_ones(out)] == [
        ("c05", 1, None),
        ("c05", 2, "nonsense"),
        ("c05", 3, "nonsense"),
    ]
    # a later repetition does not count, and neither does c13, which is left out
    out = printed(model=True, record=True, reader=Honest(c05=[UNUSABLE, LATE], c13=[LATE]))  # fmt: skip
    assert len(recorded(out)) == 15


def wrong_ones(out):
    assert out.count("wrong answers recorded") == 1
    return [json.loads(x.removeprefix("wrong answer: ")) for x in out if x.startswith("wrong answer: ")]  # fmt: skip


def test_the_wrong_and_rejected_answers_of_all_repetitions_are_kept():
    good = Honest().read(CASES[1].document)
    out = printed(model=True, record=True, reader=Honest(c02=[good, UNUSABLE, LATE], c14=[UNUSABLE], c13=[good]))  # fmt: skip
    rows = wrong_ones(out)
    assert [(r["case"], r["repetition"]) for r in rows] == [
        ("c13", 1), ("c14", 1), ("c02", 2), ("c13", 2), ("c14", 2), ("c02", 3), ("c13", 3), ("c14", 3),
    ]  # fmt: skip
    assert rows[2] == {
        "case": "c02",
        "repetition": 2,
        "step": "by_hand",
        "label": "schedule",
        "reasons": ["the answer does not have the agreed form"],
        "answer": "nonsense",
    }
    assert (
        rows[1]["step"] == rows[1]["label"] == "by_hand"
    )  # rejected, and right by chance
    assert rows[0]["answer"] == good.raw
    assert len(recorded(out)) == 15
    # both closing lines come after every line of both files
    assert out[-2:] == ["recorded", "wrong answers recorded"]


def test_a_run_without_a_mistake_gives_an_empty_file():
    out = printed(model=True, record=True, reader=Honest())
    assert wrong_ones(out) == [] and out[-1] == "wrong answers recorded"


# ---------------------------------------------------------------- what the model judged


def judged(name, value, quote=None):
    """The right answer to this document, with another answer to the question about safety."""
    given = Honest().read(next(c.document for c in CASES if c.id == name))
    fields = {k: v for k, v in given.raw["fields"].items() if k != "safety"}
    if value is not ...:
        fields["safety"] = value and {"value": value, "quote": quote}
    return replace(given, raw={**given.raw, "fields": fields})


def test_the_judgement_of_the_model_per_document():
    """A step can be right by the word list alone, so it does not show a wrong judgement."""
    reader = Honest(
        c01=[judged("c01", "yes", "Update 21"), judged("c01", "unclear", "Update 21"), judged("c01", "not_stated")],
        c02=[judged("c02", None), judged("c02", ...), UNUSABLE],
        c03=[judged("c03", "yes", "not in the text")],  # the guard rejects it, and the value is shown
        c04=[judged("c04", "secret text", "scada-01")],
        c05=[LATE, judged("c05", "not_stated")],
    )  # fmt: skip
    out = printed(model=True, reader=reader)
    assert [x for x in out if x.startswith("safety: ")] == [
        "safety: c01: yes, unclear, not_stated",
        "safety: c02: missing, missing, missing",
        "safety: c03: yes, yes, yes",
        "safety: c04: not allowed, not allowed, not allowed",
        "safety: c05: missing, not_stated, not_stated",
        "safety: not_stated every time in all other documents",
    ]
    assert not any("secret" in x for x in out)
    model = out.index("model made-model, intake-v1-made (16 documents, 3 repetitions)")
    assert model < out.index("safety: c01: yes, unclear, not_stated") < out.index("pass mark: missed")  # fmt: skip


def test_no_closing_line_if_there_is_no_other_document():
    rows = [r for r in three_repetitions(Honest(c01=[judged("c01", None)])) if r.case.id == "c01"]  # fmt: skip
    assert evaluate.judgements(PACK, rows) == ["safety: c01: missing, missing, missing"]
    assert evaluate.judgements(VISIT, rows) == []  # no such field


def test_without_record_nothing_is_recorded():
    out = printed(model=True, reader=Honest(c02=[UNUSABLE]))
    assert not any("record" in line or line.startswith("wrong answer") for line in out)


# ---------------------------------------------------------------- LangSmith


class FakeLangSmith:
    def __init__(self, examples=None):
        self.examples = examples
        self.created: list = []

    def has_dataset(self, dataset_name):
        assert dataset_name == "document-intake-eval-v1"
        return self.examples is not None

    def create_dataset(self, name, description):
        self.examples = []

    def create_examples(self, dataset_name, examples):
        self.created = examples
        assert self.examples is not None
        self.examples += [SimpleNamespace(**e) for e in examples]

    def list_examples(self, dataset_name):
        return self.examples


def store(client, rows, calls):
    def evaluate(target, data, evaluators, num_repetitions, **more):
        for _ in range(num_repetitions):
            for e in data:
                run = SimpleNamespace(outputs=target(dict(e.inputs)))
                calls.append((e, run.outputs, evaluators[0](run, e)["results"]))
        return SimpleNamespace(experiment_name="made-experiment")

    return experiment.store(SCORING, CASES, rows, Prices(), {}, client, evaluate)


def three_repetitions(reader):
    rows: list[Scored] = []
    for n in range(1, 4):
        rows += reader_arm(PACK, CASES, reader, CLOCK, n)
    return rows


def test_a_missing_dataset_is_created_and_the_run_is_stored():
    client, calls = FakeLangSmith(), []
    rows = three_repetitions(Honest(c02=[UNUSABLE, UNUSABLE, LATE]))
    assert store(client, rows, calls) == "LangSmith: stored as the experiment made-experiment."  # fmt: skip
    assert [set(e["inputs"]) for e in client.created] == [{"text"}] * 16
    assert client.created[0]["outputs"] == {"doc_type": "change_request", "step": "schedule"}  # fmt: skip
    assert len(calls) == 48
    c02 = [(out["repetition"], out["guard_result"]) for e, out, _ in calls if e.metadata["case"] == "c02"]  # fmt: skip
    assert c02 == [(1, "rejected"), (2, "rejected"), (3, "no_answer")]
    assert calls[0][2] == [
        {"key": "type_right", "score": 1},
        {"key": "step_right", "score": 1},
        {"key": "wrongly_proposed_schedule", "score": 0},
        {"key": "missed_escalate", "score": 0},
        {"key": "rejected_by_guard", "score": 0},
    ]


def test_a_dataset_that_differs_is_left_alone():
    examples = [SimpleNamespace(**experiment._example(c)) for c in CASES]
    examples[3].outputs = {"doc_type": "change_request", "step": "schedule"}
    client, calls = FakeLangSmith(examples), []
    line = store(client, three_repetitions(Honest()), calls)
    assert line == (
        "LangSmith: the dataset document-intake-eval-v1 differs from the files. Nothing was changed there, and this "
        "run was not stored."
    )
    assert (client.created, calls) == ([], [])


def test_if_langsmith_fails_the_result_is_printed_all_the_same():
    class Broken:
        def has_dataset(self, dataset_name):
            raise ConnectionError(f"text with {KEY}")

    out = printed(model=True, record=True, reader=Honest(), client=Broken())
    assert "pass mark: passed" in out and len(recorded(out)) == 15
    assert out[-1] == "LangSmith: this run was not stored (ConnectionError)."


def test_a_key_for_langsmith_is_enough(monkeypatch):
    monkeypatch.setattr(experiment, "store", lambda *args: "LangSmith: made")
    env = {"LANGSMITH_API_KEY": "k"}
    assert printed(model=True, reader=Honest(), env=env)[-1] == "LangSmith: made"
    assert printed(model=True, reader=Honest())[-1] == "pass mark: passed"
    assert printed(env=env)[-1] == NOT_JUDGED  # never without --model


def test_labels_are_read_from_the_pack():
    assert isinstance(CASES[0], Labelled) and evaluate.REPETITIONS == 3
    assert [(c.id, c.doc_type, c.step) for c in CASES][12:15] == [
        ("c13", "change_request", "ask"),
        ("c14", "other", "by_hand"),
        ("c15", "other", "by_hand"),
    ]
