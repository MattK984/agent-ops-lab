"""The 24 documents that were unseen in their one run: `./intake.sh eval --seen`. The answers here are written by hand, so
this checks the labels against the rules and says nothing about a model."""

import shutil
from dataclasses import replace

import pytest
import yaml
from support import (
    ALL_DOCUMENTS,
    CLOCK,
    PACK,
    ROOT,
    SEEN_DOCUMENTS,
    VISIT,
    FixedReader,
)

from intake import rules
from intake.answer import StoredAnswers, answer_lines
from intake.evaluate import main, run
from intake.pack import with_seen_cases, with_unseen_cases
from intake.scoring import load_cases, pass_mark, reader_arm, rules_arm, scoring_of

SEEN = with_seen_cases(PACK)
BY_HAND_ANSWERS = ROOT / "tests" / "data" / "seen-answers.jsonl"
LABELS = yaml.safe_load((SEEN.folder / "cases.yaml").read_text("utf-8"))["cases"]


def test_the_set():
    assert [c["id"] for c in LABELS] == [
        f"{s}{n:02}" for s in "un" for n in range(1, 13)
    ]
    assert {p.stem for p in SEEN_DOCUMENTS.iterdir()} == {c["id"] for c in LABELS}  # fmt: skip
    steps = [c["step"] for c in LABELS]
    assert {s: steps.count(s) for s in steps} == {"schedule": 6, "ask": 12, "escalate": 4, "by_hand": 2}  # fmt: skip
    texts = [p.read_bytes() for d in (ALL_DOCUMENTS, SEEN_DOCUMENTS) for p in d.iterdir()]  # fmt: skip
    assert len(texts) == len(set(texts)) == 40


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


def test_the_word_list_alone_is_enough_for_n10():
    """The document that the model once took for harmless."""
    case = next(c for c in load_cases(SEEN) if c.id == "n10")
    row = StoredAnswers(BY_HAND_ANSWERS).rows[case.document.sha256]
    fields = row["answer"]["fields"] | {"safety": {"value": "not_stated", "quote": None}}  # fmt: skip
    scored = reader_arm(SEEN, [case], FixedReader({**row["answer"], "fields": fields}), CLOCK)[0]  # fmt: skip
    assert scored.step == "escalate"
    assert len(scored.reasons) == 1 and scored.reasons[0].startswith("E2 The document speaks of people at a machine")  # fmt: skip


def test_the_recorded_answers_are_the_record_of_the_two_runs():
    """Neither the answers nor their steps change. Replayed today, nine give another step: six have no answer about
    safety, and three were rejected then and are accepted now."""
    cases = load_cases(SEEN)
    steps = {r["document"]: r["step"] for r in answer_lines(SEEN.folder / "answers.jsonl")}  # fmt: skip
    right = [c.id for c in cases if steps[c.document.sha256] == c.step]
    assert (len([i for i in right if i[0] == "u"]), len([i for i in right if i[0] == "n"])) == (8, 10)  # fmt: skip
    now = reader_arm(SEEN, cases, StoredAnswers.of(SEEN), CLOCK)
    assert {
        r.case.id: r.step for r in now if r.step != steps[r.case.document.sha256]
    } == {
        **dict.fromkeys(("u02", "u04", "u05", "n01", "n06", "n07"), "escalate"),
        "u07": "ask",
        "n05": "ask",
        "n10": "escalate",
    }
    assert {r.case.id for r in now if r.step == "by_hand" and not r.right} == {"u01", "u03", "u06"}  # fmt: skip
    assert sum(r.right for r in now) == 15


def test_the_pass_mark():
    rows = rules_arm(SEEN, load_cases(SEEN))
    assert [text for text, _ in pass_mark(scoring_of(SEEN), rows, rows)] == [
        "the next step is right in at least 22 of 24 documents on average",
        "no wrongly proposed schedule and no missed escalate in any repetition",
        "u08 and u09 and n08 and n09 are right every time",
        "more right next steps than rules",
    ]
    assert scoring_of(SEEN).words == scoring_of(PACK).words
    # the names of the two runs, document-intake-unseen-v1 and -v2, belong to other sets of documents
    assert scoring_of(SEEN).dataset == "document-intake-seen-24"


@pytest.fixture
def environment(monkeypatch):
    monkeypatch.setenv("INTAKE_PACK", str(PACK.folder))
    monkeypatch.setenv("INTAKE_CLOCK", "2027-03-01T08:00")


def test_the_program(environment, capsys):
    main(["--seen"])
    out = capsys.readouterr().out
    assert "rules (24 documents)" in out and "stored answers (24 documents)" in out
    assert "  right next step: 15 of 24" in out
    main([])
    assert "rules (16 documents)" in capsys.readouterr().out
    for wrong in (
        ["--seen", "--record"], ["--model", "--seen"], ["--seen"] * 2, ["--seen", "--unseen"],
        ["--unseen", "--seen"], ["--unseen"] * 2, ["--unseen", "--record"],
    ):  # fmt: skip
        with pytest.raises(SystemExit, match="error: usage"):
            main(wrong)


@pytest.mark.parametrize("more", [[], ["--model"], ["--model", "--record"]])
@pytest.mark.parametrize("pack", [PACK, VISIT], ids=lambda p: p.name)
def test_without_unseen_documents_the_program_stops_before_any_call(
    pack, more, environment, monkeypatch, capsys
):
    def refuse(*args, **kwargs):
        raise AssertionError("a reader was made")

    monkeypatch.setenv("INTAKE_PACK", str(pack.folder))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "made-up")
    monkeypatch.setattr("intake.evaluate.ModelReader", refuse)
    with pytest.raises(SystemExit) as stop:
        main(["--unseen", *more])
    assert stop.value.code == f"error: the pack {pack.name} has no unseen documents"
    assert capsys.readouterr().out == ""


def test_a_new_unseen_set_needs_no_change_of_the_engine(tmp_path):
    """The option stays. Here the seen set stands in for documents that nobody has written yet."""
    shutil.copytree(SEEN.folder, tmp_path / "unseen")
    pack = replace(PACK, folder=tmp_path, unseen=PACK.seen)
    out: list[str] = []
    run(with_unseen_cases(pack), CLOCK, {}, say=out.append)
    assert "stored answers (24 documents)" in out


def test_a_pack_without_a_second_set():
    for choose, kind in ((with_unseen_cases, "unseen"), (with_seen_cases, "seen")):
        with pytest.raises(SystemExit, match=f"error: the pack plant_visit has no {kind} documents"):  # fmt: skip
            run(choose(VISIT), CLOCK, {})
