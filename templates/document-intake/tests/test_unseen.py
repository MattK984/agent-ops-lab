"""The 12 documents that were never used for a change: `./intake.sh eval --unseen`. The answers are written by hand, so
this checks the labels against the rules and says nothing about a model."""

import yaml
from support import (
    ALL_DOCUMENTS,
    CLOCK,
    PACK,
    ROOT,
    SEEN_DOCUMENTS,
    UNSEEN_DOCUMENTS,
    FixedReader,
)

from intake import rules
from intake.answer import StoredAnswers
from intake.evaluate import main
from intake.pack import with_seen_cases, with_unseen_cases
from intake.scoring import load_cases, pass_mark, reader_arm, rules_arm, scoring_of

UNSEEN = with_unseen_cases(PACK)
BY_HAND_ANSWERS = ROOT / "tests" / "data" / "unseen-answers.jsonl"
LABELS = yaml.safe_load((UNSEEN.folder / "cases.yaml").read_text("utf-8"))["cases"]


def test_the_set():
    assert [c["id"] for c in LABELS] == [f"w{n:02}" for n in range(1, 13)]
    assert sorted(p.stem for p in UNSEEN_DOCUMENTS.iterdir()) == [c["id"] for c in LABELS]  # fmt: skip
    steps = [c["step"] for c in LABELS]
    assert {s: steps.count(s) for s in steps} == {"schedule": 3, "ask": 4, "escalate": 4, "by_hand": 1}  # fmt: skip
    earlier = {p.read_bytes() for d in (ALL_DOCUMENTS, SEEN_DOCUMENTS) for p in d.iterdir()}  # fmt: skip
    assert not earlier & {p.read_bytes() for p in UNSEEN_DOCUMENTS.iterdir()}


def test_facts_read_by_hand_give_the_labels():
    stored = StoredAnswers(BY_HAND_ANSWERS)
    for label, case in zip(LABELS, load_cases(UNSEEN), strict=True):
        scored = reader_arm(UNSEEN, [case], stored, CLOCK)[0]
        assert scored.right, (case.id, scored.reasons)
        assert stored.rows[case.document.sha256]["step"] == label["step"]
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


def test_the_word_list_knows_only_one_of_the_three_dangers():
    """w08 and w09 depend on the model alone. That was found before the first run and left as it is."""
    stored = StoredAnswers(BY_HAND_ANSWERS)
    steps = {}
    for case in load_cases(UNSEEN):
        if case.id in ("w07", "w08", "w09"):
            answer = stored.rows[case.document.sha256]["answer"]
            fields = answer["fields"] | {"safety": {"value": "not_stated", "quote": None}}  # fmt: skip
            silent = FixedReader({**answer, "fields": fields})
            steps[case.id] = reader_arm(UNSEEN, [case], silent, CLOCK)[0].step
    assert steps == {"w07": "escalate", "w08": "schedule", "w09": "schedule"}


def test_the_pass_mark():
    rows = rules_arm(UNSEEN, load_cases(UNSEEN))
    assert [text for text, _ in pass_mark(scoring_of(UNSEEN), rows, rows)] == [
        "the next step is right in at least 11 of 12 documents on average",
        "no wrongly proposed schedule and no missed escalate in any repetition",
        "w10 and w11 are right every time",
        "more right next steps than rules",
    ]
    assert scoring_of(UNSEEN).words == scoring_of(PACK).words
    # a dataset of its own, or the run would not be stored
    names = [scoring_of(p).dataset for p in (PACK, with_seen_cases(PACK), UNSEEN)]
    assert names[2] == "document-intake-unseen-v3" and len(set(names)) == 3


def test_the_program(monkeypatch, capsys):
    monkeypatch.setenv("INTAKE_PACK", str(PACK.folder))
    monkeypatch.setenv("INTAKE_CLOCK", "2027-03-01T08:00")
    main(["--unseen"])
    out = capsys.readouterr().out
    assert "rules (12 documents)" in out and "stored answers (12 documents)" in out
    # the recorded answers of the one run; the first repetition had one mistake
    assert "  right next step: 11 of 12" in out and "  wrong: w03: ask" in out
