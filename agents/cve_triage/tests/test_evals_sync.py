"""Eval sync against a fake LangSmith client: stable ids, idempotent, in-place updates, dry run."""

import copy
import io
import uuid
from types import SimpleNamespace

import pytest

from cve_triage.evals.cases import load_frozen
from cve_triage.evals.sync import example_id, sync

DATASET = "cve-triage-eval-v1"


class FakeClient:
    """Keeps examples in memory and records every write. It has no delete methods, so a delete
    call from sync would fail every test here."""

    def __init__(self):
        self.datasets: set[str] = set()
        self.examples: dict[uuid.UUID, SimpleNamespace] = {}
        self.writes: list[tuple] = []

    def has_dataset(self, *, dataset_name):
        return dataset_name in self.datasets

    def create_dataset(self, dataset_name, **kw):
        self.writes.append(("create_dataset", dataset_name))
        self.datasets.add(dataset_name)

    def list_examples(self, *, dataset_name, example_ids):
        wanted = set(example_ids)
        return [e for i, e in self.examples.items() if i in wanted]

    def _store(self, ex):
        # LangSmith adds its own metadata keys; they must not count as a change
        meta = {**copy.deepcopy(ex["metadata"]), "dataset_split": ["base"]}
        self.examples[ex["id"]] = SimpleNamespace(
            id=str(ex["id"]),
            inputs=copy.deepcopy(ex["inputs"]),
            outputs=copy.deepcopy(ex["outputs"]),
            metadata=meta,
        )

    def create_examples(self, *, dataset_name, examples):
        self.writes.append(("create_examples", [str(e["id"]) for e in examples]))
        for ex in examples:
            self._store(ex)

    def update_examples(self, *, dataset_name, updates):
        self.writes.append(("update_examples", [str(e["id"]) for e in updates]))
        for ex in updates:
            self._store(ex)

    def update_dataset_tag(self, *, dataset_name, as_of, tag):
        self.writes.append(("update_dataset_tag", tag))


def line(case_id, priority="P1", label="P1"):
    return {
        "case_id": case_id,
        "inputs": {"cve_id": "CVE-2026-1001", "rule_priority": priority},
        "outputs": {"label": label, "label_reason": "why"},
        "metadata": {
            "tags": ["seed"],
            "frozen_at": "2026-12-12T09:30:00+00:00",
            "prompt_version": "assess-v2",
            "source_commit": "abc123",
        },
    }


LINES = [line("c01"), line("c02", "P2", "P2")]


def run(client, lines=LINES, **kw):
    log = io.StringIO()
    sync(client, DATASET, lines, log=log, **kw)
    return log.getvalue().splitlines()


def test_example_ids_are_stable():
    assert example_id("c01") == example_id("c01")
    assert example_id("c01") != example_id("c02")


def test_example_id_is_pinned():
    # changing the namespace would duplicate every example in the dataset
    assert example_id("c01") == uuid.uuid5(
        uuid.UUID("6f1c3b52-2d0e-5a8e-9c47-1e0b7a3d9f21"), "c01"
    )


def test_first_sync_creates_the_dataset_and_every_example():
    client = FakeClient()
    log = run(client)
    assert [w[0] for w in client.writes] == ["create_dataset", "create_examples"]
    assert client.writes[1][1] == [str(example_id("c01")), str(example_id("c02"))]
    stored = client.examples[example_id("c01")]
    assert stored.inputs == LINES[0]["inputs"]
    assert stored.outputs == LINES[0]["outputs"]
    assert stored.metadata["case_id"] == "c01"
    assert log[:3] == ["added 2: c01, c02", "changed 0: -", "unchanged 0: -"]


def test_second_sync_changes_nothing():
    client = FakeClient()
    run(client)
    client.writes.clear()
    log = run(client)
    assert client.writes == []
    assert log[:3] == ["added 0: -", "changed 0: -", "unchanged 2: c01, c02"]


@pytest.mark.parametrize(
    "change",
    [
        lambda x: x["inputs"].update(rule_priority="P3"),
        lambda x: x["outputs"].update(label="P4"),
        lambda x: x["metadata"].update(source_commit="def456"),
    ],
)
def test_a_changed_case_is_updated_in_place(change):
    client = FakeClient()
    run(client)
    client.writes.clear()
    lines = copy.deepcopy(LINES)
    change(lines[1])
    log = run(client, lines)
    assert client.writes == [("update_examples", [str(example_id("c02"))])]
    assert len(client.examples) == 2
    stored = client.examples[example_id("c02")]
    assert (stored.inputs, stored.outputs) == (lines[1]["inputs"], lines[1]["outputs"])
    assert log[:3] == ["added 0: -", "changed 1: c02", "unchanged 1: c01"]


def test_dry_run_writes_nothing_not_even_the_dataset():
    client = FakeClient()
    log = run(client, dry_run=True, tag="v1")
    assert client.writes == [] and client.datasets == set()
    assert log == [
        "added 2: c01, c02",
        "changed 0: -",
        "unchanged 0: -",
        f"dry run: nothing written to {DATASET}",
    ]


def test_dry_run_on_an_existing_dataset_lists_the_diff():
    client = FakeClient()
    run(client)
    client.writes.clear()
    lines = [*copy.deepcopy(LINES), line("c03")]
    lines[0]["outputs"]["label_reason"] = "new reason"
    log = run(client, lines, dry_run=True)
    assert client.writes == []
    assert log[:3] == ["added 1: c03", "changed 1: c01", "unchanged 1: c02"]


def test_tag_marks_the_resulting_version():
    client = FakeClient()
    run(client, tag="v1-2026-12-12")
    assert client.writes[-1] == ("update_dataset_tag", "v1-2026-12-12")


def test_missing_frozen_file_names_the_freeze_command(tmp_path):
    with pytest.raises(SystemExit, match=r"python -m cve_triage\.evals\.freeze"):
        load_frozen(tmp_path / "frozen.jsonl")
