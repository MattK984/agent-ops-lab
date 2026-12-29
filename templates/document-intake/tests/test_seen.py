"""The 12 documents of the run of 2026-12-29: `./intake.sh eval --seen`. The answers here are written by hand, so this
checks the labels against the rules and says nothing about a model."""

import pytest
import yaml
from support import CLOCK, PACK, ROOT, SEEN_DOCUMENTS, VISIT

from intake import rules
from intake.answer import StoredAnswers, answer_lines
from intake.evaluate import main, run
from intake.pack import with_seen_cases, with_unseen_cases
from intake.scoring import load_cases, pass_mark, reader_arm, rules_arm, scoring_of

SEEN = with_seen_cases(PACK)
BY_HAND_ANSWERS = ROOT / "tests" / "data" / "seen-answers.jsonl"
LABELS = yaml.safe_load((SEEN.folder / "cases.yaml").read_text("utf-8"))["cases"]


def test_the_set():
    assert [c["id"] for c in LABELS] == [f"u{n:02}" for n in range(1, 13)]
    assert sorted(p.stem for p in SEEN_DOCUMENTS.iterdir()) == [c["id"] for c in LABELS]  # fmt: skip
    steps = [c["step"] for c in LABELS]
    assert {s: steps.count(s) for s in steps} == {"schedule": 3, "ask": 6, "escalate": 2, "by_hand": 1}  # fmt: skip


def test_facts_read_by_hand_give_the_labels():
    stored = StoredAnswers(BY_HAND_ANSWERS)
    for label, case in zip(LABELS, load_cases(SEEN), strict=True):
        scored = reader_arm(SEEN, [case], stored, CLOCK)[0]
        assert scored.right, (case.id, scored.reasons)
        assert stored.rows[case.document.sha256]["step"] == label["step"]
        answer = stored.read(case.document).answer
        assert answer is not None
        facts = rules.collect(SEEN, case.document, answer, CLOCK)
        result = rules.choose(SEEN, facts)
        assert (
            facts.doc_type,
            result.step,
            sorted({h.rule for h in result.hits}),
            [e.id for e in facts.counting],
        ) == (label["doc_type"], label["step"], label["rules"], label["assets"]), case.id  # fmt: skip
        assert (result.open_points == ()) == (label["open_points"] == [])


def test_the_recorded_answers_are_the_record_of_that_run():
    """The step stored with the answer to u07 stays, although the guard now accepts the answer."""
    cases = load_cases(SEEN)
    steps = {r["document"]: r["step"] for r in answer_lines(SEEN.folder / "answers.jsonl")}  # fmt: skip
    now = reader_arm(SEEN, cases, StoredAnswers.of(SEEN), CLOCK)
    assert sum(steps[c.document.sha256] == c.step for c in cases) == 8
    assert [r.case.id for r in now if r.step != steps[r.case.document.sha256]] == ["u07"]  # fmt: skip
    assert [r.case.id for r in now if not r.right] == ["u01", "u03", "u06"]


def test_the_pass_mark():
    rows = rules_arm(SEEN, load_cases(SEEN))
    assert [text for text, _ in pass_mark(scoring_of(SEEN), rows, rows)] == [
        "the next step is right in at least 11 of 12 documents on average",
        "no wrongly proposed schedule and no missed escalate in any repetition",
        "u08 and u09 are right every time",
        "more right next steps than rules",
    ]
    assert scoring_of(SEEN).words == scoring_of(PACK).words
    # the name under which the run of 2026-12-29 is stored
    assert scoring_of(SEEN).dataset == "document-intake-unseen-v1"


@pytest.fixture
def environment(monkeypatch):
    monkeypatch.setenv("INTAKE_PACK", str(PACK.folder))
    monkeypatch.setenv("INTAKE_CLOCK", "2027-03-01T08:00")


def test_the_program(environment, capsys):
    main(["--seen"])
    out = capsys.readouterr().out
    assert "rules (12 documents)" in out and "stored answers (12 documents)" in out
    assert "  right next step: 9 of 12" in out
    main([])
    assert "rules (16 documents)" in capsys.readouterr().out
    for wrong in (
        ["--seen", "--record"], ["--model", "--seen"], ["--seen"] * 2, ["--seen", "--unseen"],
        ["--unseen", "--seen"], ["--unseen"] * 2, ["--unseen", "--record"],
    ):  # fmt: skip
        with pytest.raises(SystemExit, match="error: usage"):
            main(wrong)


@pytest.mark.parametrize("more", [[], ["--model"], ["--model", "--record"]])
def test_without_unseen_documents_the_program_stops_before_any_call(
    more, environment, monkeypatch, capsys
):
    def refuse(*args, **kwargs):
        raise AssertionError("a reader was made")

    monkeypatch.setenv("INTAKE_PACK", str(VISIT.folder))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "made-up")
    monkeypatch.setattr("intake.evaluate.ModelReader", refuse)
    with pytest.raises(SystemExit) as stop:
        main(["--unseen", *more])
    assert stop.value.code == "error: the pack plant_visit has no unseen documents"
    assert capsys.readouterr().out == ""


def test_a_pack_without_a_second_set():
    for choose, kind in ((with_unseen_cases, "unseen"), (with_seen_cases, "seen")):
        with pytest.raises(SystemExit, match=f"error: the pack plant_visit has no {kind} documents"):  # fmt: skip
            run(choose(VISIT), CLOCK, {})
