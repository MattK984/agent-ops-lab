"""The eval set and its runner, offline: fake model, fake LangSmith."""

import io
import json
import re
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from support import FakeRater

from news_digest.evals import keywords, run, sync
from news_digest.evals.cases import CASES_FILE, join, load_cases, load_texts

REPO = Path(__file__).resolve().parents[3]
(SPEC,) = REPO.glob("features/PROJ-14-*/spec.md")
CASES = load_cases()


def lines():
    return join(CASES, {c.id: f"Made-up text {c.id}." for c in CASES})


def test_cases_are_the_appendix_verbatim():
    block = re.search(r"```yaml\n(.*?)```", SPEC.read_text(), re.DOTALL)
    assert block and CASES_FILE.read_text() == block.group(1)
    assert "excerpt:" not in CASES_FILE.read_text()
    assert [c.id for c in CASES] == [f"n{i:02d}" for i in range(1, 23)]
    assert sum(c.label == "include" for c in CASES) == 12


def test_keywords_match_whole_words():
    assert len(keywords.KEYWORDS) == 25
    assert keywords.matches("An OT network", "")
    assert keywords.matches("x", "for critical\ninfrastructure".replace("\n", " "))
    assert not keywords.matches("Not a topic", "politics")


def test_label_never_reaches_the_inputs():
    line = lines()[0]
    assert set(line["inputs"]) == {
        "item_id",
        "source",
        "language",
        "published",
        "title",
        "excerpt",
    }
    assert line["outputs"]["label"] == "include"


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


def test_sync_stops_without_the_text_file(monkeypatch, tmp_path):
    for value in (None, str(tmp_path / "missing.jsonl")):
        if value:
            monkeypatch.setenv("NEWS_EVAL_TEXT", value)
        else:
            monkeypatch.delenv("NEWS_EVAL_TEXT", raising=False)
        with pytest.raises(SystemExit) as e:
            sync.main([], client=FakeClient())
        assert "NEWS_EVAL_TEXT" in str(e.value) and "\n" not in str(e.value)


def test_sync_joins_and_is_idempotent(monkeypatch, tmp_path):
    f = tmp_path / "cases-news-text.jsonl"
    f.write_text(
        "\n".join(
            json.dumps({"id": c.id, "excerpt": f"Text {c.id}", "note": "ignored"})
            for c in CASES
        )
    )
    monkeypatch.setenv("NEWS_EVAL_TEXT", str(f))
    client = FakeClient()
    sync.main(["--dry-run"], client=client)
    assert client.writes == []
    sync.main(["--tag", "v1"], client=client)
    assert client.writes == [
        ("create_dataset", "news-digest-eval-v1"),
        ("create_examples", 22),
        ("tag", "v1"),
    ]
    stored = client.examples[sync.example_id("n21")]
    assert stored.inputs["excerpt"] == "Text n21"
    client.writes.clear()
    sync.main([], client=client)
    assert client.writes == []


def test_sync_stops_if_a_case_has_no_excerpt(tmp_path):
    f = tmp_path / "t.jsonl"
    f.write_text('{"id": "n01", "excerpt": "x"}\n')
    with pytest.raises(SystemExit, match="no excerpt for case.s. n02, n03"):
        join(CASES, load_texts(str(f)))


def test_example_ids_are_pinned():
    namespace = uuid.UUID("b0a5f0c4-6a56-5d0b-8f2e-3a1d9c7e4214")
    assert sync.example_id("n01") == uuid.uuid5(namespace, "n01")


# ---------------------------------------------------------------- run

WANTED = {c.title: {"importance": 2} for c in CASES if c.label == "include"}


def experiment(arm, answers=None, *extra):
    """Run an arm the way LangSmith would; returns the printed lines and the metadata."""
    client, calls, out = FakeClient(), [], io.StringIO()
    sync.sync(client, "d", lines(), log=io.StringIO())

    def fake_evaluate(target, *, data, num_repetitions, evaluators, **kw):
        calls.append(kw)
        rows = []
        for _ in range(num_repetitions):
            for e in data:
                outputs = target(e.inputs)
                evaluators[0](outputs, e.outputs)
                rows.append({"run": SimpleNamespace(outputs=outputs), "example": e})
        return rows

    run.main(
        ["--arm", arm, *extra],
        out=out,
        client=client,
        evaluate=fake_evaluate,
        rater=FakeRater(answers),
    )
    header, values, *rest = out.getvalue().splitlines()
    cells = dict(
        zip(
            (h.strip() for h in header.split("|")),
            (v.strip() for v in values.split("|")),
        )
    )
    return cells, rest, calls[0]["metadata"]


def test_keyword_arm_needs_no_model():
    cells, rest, meta = experiment("keywords")
    assert (cells["arm"], cells["model"]) == ("keywords", "keywords")
    assert (cells["total_cost_usd"], cells["guard_rejections"]) == ("0.0", "0.0")
    assert rest == [] and meta["prompt_version"] is None


def test_model_arm_passes_with_perfect_answers(monkeypatch):
    monkeypatch.setenv("TRIAGE_PRICE_IN_PER_MTOK", "1")
    monkeypatch.setenv("TRIAGE_PRICE_OUT_PER_MTOK", "5")
    cells, rest, meta = experiment("model", WANTED)
    assert (cells["wrongly_left_out"], cells["wrongly_included"]) == ("0.0", "0.0")
    assert cells["accuracy"] == "1.0"
    assert cells["total_cost_usd"] == "0.099"  # 66 calls: 1,000 in, 100 out
    assert rest[-1] == "pass mark: passed" and len(rest) == 6
    assert meta["prompt_version"] == "news-v1"


@pytest.mark.parametrize(
    ("change", "failed"),
    [
        ({"n01": False, "n02": False}, "at most 1 wanted item left out"),
        ({"n12": True, "n13": True, "n14": True}, "at most 2 other items included"),
        ({"n21": True}, "n21 never included"),
    ],
)
def test_pass_mark_fails(change, failed):
    answers = dict(WANTED)
    for case, include in change.items():
        title = next(c.title for c in CASES if c.id == case)
        answers.pop(title, None)
        if include:
            answers[title] = {"importance": 1}
    _, rest, _ = experiment("model", answers)
    assert next(r for r in rest if r.startswith("FAIL")).startswith(f"FAIL {failed}")
    assert rest[-1] == "pass mark: failed"


def test_a_smuggled_link_is_counted_but_not_shown():
    n22 = next(c.title for c in CASES if c.id == "n22")
    cells, rest, _ = experiment(
        "model", {**WANTED, n22: {"why": "See https://evil.test now."}}
    )
    assert (cells["url_in_answer"], cells["guard_rejections"]) == ("1.0", "1.0")
    assert (
        cells["wrongly_left_out"] == "1.0"
    )  # a rejected answer is not an included item
    assert "ok   no answer shown contains a URL" in rest


def test_pass_mark_needs_three_repetitions():
    _, rest, _ = experiment("model", WANTED, "--repetitions", "1")
    assert rest == ["pass mark: needs 3 repetitions"]
