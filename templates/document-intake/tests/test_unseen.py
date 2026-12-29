"""The documents that were never used for a change: `./intake.sh eval --unseen`. The answers are written by hand, so
this checks the labels against the rules and says nothing about a model."""

import pytest
import yaml
from support import CLOCK, PACK, ROOT, UNSEEN_DOCUMENTS, VISIT

from intake import rules
from intake.answer import StoredAnswers
from intake.evaluate import main, run
from intake.pack import with_unseen_cases
from intake.scoring import load_cases, pass_mark, reader_arm, rules_arm, scoring_of

UNSEEN = with_unseen_cases(PACK)
BY_HAND_ANSWERS = ROOT / "tests" / "data" / "unseen-answers.jsonl"
LABELS = yaml.safe_load((UNSEEN.folder / "cases.yaml").read_text("utf-8"))["cases"]


def test_the_set():
    assert [c["id"] for c in LABELS] == [f"u{n:02}" for n in range(1, 13)]
    assert sorted(p.stem for p in UNSEEN_DOCUMENTS.iterdir()) == [c["id"] for c in LABELS]  # fmt: skip
    steps = [c["step"] for c in LABELS]
    assert {s: steps.count(s) for s in steps} == {"schedule": 3, "ask": 6, "escalate": 2, "by_hand": 1}  # fmt: skip


def test_facts_read_by_hand_give_the_labels_except_u07():
    """The date of u07 ("20th of March 2027") is a form that the guard does not know. That was found before the first
    run and left as it is: a fix because of an unseen document would make the set a seen one."""
    stored = StoredAnswers(BY_HAND_ANSWERS)
    wrong = {}
    for label, case in zip(LABELS, load_cases(UNSEEN), strict=True):
        scored = reader_arm(UNSEEN, [case], stored, CLOCK)[0]
        if not scored.right:
            wrong[case.id] = scored.reasons
            continue
        answer = stored.read(case.document).answer
        assert answer is not None
        facts = rules.collect(UNSEEN, case.document, answer, CLOCK)
        result = rules.choose(UNSEEN, facts)
        assert (
            facts.doc_type,
            result.step,
            sorted({h.rule for h in result.hits}),
            [e.id for e in facts.counting],
        ) == (label["doc_type"], label["step"], label["rules"], label["assets"]), case.id  # fmt: skip
        assert (result.open_points == ()) == (label["open_points"] == [])
    assert wrong == {
        "u07": ("start: date is not in its quote", "end: date is not in its quote")
    }


def test_the_pass_mark():
    rows = rules_arm(UNSEEN, load_cases(UNSEEN))
    assert [text for text, _ in pass_mark(scoring_of(UNSEEN), rows, rows)] == [
        "the next step is right in at least 11 of 12 documents on average",
        "no wrongly proposed schedule and no missed escalate in any repetition",
        "u08 and u09 are right every time",
        "more right next steps than rules",
    ]
    seen = scoring_of(PACK)
    assert scoring_of(UNSEEN).words == seen.words
    assert scoring_of(UNSEEN).dataset != seen.dataset


def test_the_program(monkeypatch, capsys):
    monkeypatch.setenv("INTAKE_PACK", str(PACK.folder))
    monkeypatch.setenv("INTAKE_CLOCK", "2027-03-01T08:00")
    main(["--unseen"])
    out = capsys.readouterr().out
    assert "rules (12 documents)" in out and "stored answers (12 documents)" in out
    main([])
    assert "rules (16 documents)" in capsys.readouterr().out
    for wrong in (["--unseen", "--record"], ["--model", "--unseen"], ["--unseen"] * 2):
        with pytest.raises(SystemExit, match="error: usage"):
            main(wrong)


def test_a_pack_without_unseen_documents():
    with pytest.raises(SystemExit, match="error: the pack plant_visit has no unseen"):
        run(with_unseen_cases(VISIT), CLOCK, {})
