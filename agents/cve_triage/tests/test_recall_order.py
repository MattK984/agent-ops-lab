"""PROJ-10 (Q-2.4-09): the recall order and the eval approvals file, offline.

MemoryStore, the fixture estate and fake model/embedder (as test_trust); the eval runner with a spy
assessor and no LangSmith call. The Postgres side is in test_trust_pg.py.
"""

import io
import json
from pathlib import Path

import fixtures as fx
import pytest
import yaml
from test_checkpoint_b import FakeAssessor, go
from test_trust import analysis, approve, inventory_fixture

from cve_triage import triage
from cve_triage.assess import prompt_facts
from cve_triage.db import MemoryStore
from cve_triage.evals import run as eval_run
from cve_triage.evals.cases import DATA_DIR, load_frozen
from cve_triage.evals.run import (
    apply_approvals,
    load_approvals,
    make_target,
    unmatched_approvals,
)
from cve_triage.trust import (
    APPROVED,
    APPROVED_FIRST,
    DEFAULT_ORDER,
    RECALL_ORDERS,
    SIMILARITY,
    SOURCE,
    TIERS,
    UNCONFIRMED,
    order_recall,
    parse_order,
)

APPROVALS_FILE = DATA_DIR / "approvals.yaml"

# ---------------------------------------------------------------- parse_order


@pytest.mark.parametrize(
    ("value", "order"),
    [
        (None, SIMILARITY),
        ("", SIMILARITY),
        ("  ", SIMILARITY),
        ("similarity", SIMILARITY),
        ("SIMILARITY", SIMILARITY),
        ("approved_first", APPROVED_FIRST),
        (" APPROVED_FIRST ", APPROVED_FIRST),
        ("Approved_First", APPROVED_FIRST),
    ],
)
def test_parse_order(value, order):
    assert parse_order(value) == order


def test_parse_order_refuses_an_unknown_name():
    with pytest.raises(ValueError) as exc:
        parse_order("approved-first")
    assert str(exc.value) == (
        "TRIAGE_RECALL_ORDER has unknown order approved-first; "
        "use one of similarity, approved_first (empty = similarity)"
    )


def test_order_constants():
    assert RECALL_ORDERS == ("similarity", "approved_first")
    assert DEFAULT_ORDER == SIMILARITY


# ---------------------------------------------------------------- order_recall


def rows(*tiers):
    return [{"id": i, "tier": t} for i, t in enumerate(tiers, 1)]


def ids(rs):
    return [r["id"] for r in rs]


def test_order_recall_approved_first_keeps_similarity_order_in_each_group():
    given = rows(SOURCE, APPROVED, SOURCE, APPROVED, SOURCE, APPROVED)
    assert ids(order_recall(given, APPROVED_FIRST, 6)) == [2, 4, 6, 1, 3, 5]
    assert ids(order_recall(given, APPROVED_FIRST, 4)) == [2, 4, 6, 1]
    assert ids(order_recall(given, APPROVED_FIRST, 2)) == [2, 4]


def test_order_recall_similarity_keeps_the_input_order():
    given = rows(SOURCE, APPROVED, UNCONFIRMED, APPROVED)
    assert ids(order_recall(given, SIMILARITY, 10)) == [1, 2, 3, 4]
    assert ids(order_recall(given, SIMILARITY, 2)) == [1, 2]


def test_order_recall_does_not_filter_and_does_not_change_its_input():
    given = rows(UNCONFIRMED, APPROVED, SOURCE)
    before = json.loads(json.dumps(given))
    assert ids(order_recall(given, APPROVED_FIRST, 3)) == [2, 1, 3]
    assert given == before


# ---------------------------------------------------------------- MemoryStore.recall


@pytest.fixture
def window():
    """ids 1..10 in similarity order. Allowed by default: 1, 3, 5, 7, 8, 9, 10.

    1 source, 2 unconfirmed, 3 source, 4 approved but guard-rejected, 5 source,
    6 unconfirmed flagged, 7 source, 8 approved, 9 approved and flagged, 10 approved."""
    s = MemoryStore()
    s.analyses = [
        analysis("CVE-1", model="rule-only", vec=(1.0, 0.00)),
        analysis("CVE-2", vec=(1.0, 0.01)),
        analysis("CVE-3", model="rule-only", vec=(1.0, 0.02)),
        analysis("CVE-4", guard="rejected", vec=(1.0, 0.03)),
        analysis("CVE-5", model="rule-only", vec=(1.0, 0.04)),
        analysis("CVE-6", review=True, vec=(1.0, 0.05)),
        analysis("CVE-7", model="rule-only", vec=(1.0, 0.06)),
        analysis("CVE-8", vec=(1.0, 0.07)),
        analysis("CVE-9", review=True, vec=(1.0, 0.08)),
        analysis("CVE-10", vec=(1.0, 0.09)),
    ]
    for i in (4, 8, 9, 10):
        approve(s, i)
    return s


def recalled(store, k=3, **kw):
    return [r["cve_id"] for r in store.recall([1.0, 0.0], k, -1, **kw)]


def test_similarity_recall_is_unchanged(window):
    assert recalled(window) == ["CVE-1", "CVE-3", "CVE-5"]
    assert recalled(window, order=SIMILARITY) == ["CVE-1", "CVE-3", "CVE-5"]


def test_approved_first_recalls_approved_rows_ranked_4th_to_6th(window):
    # allowed top 6 = 1, 3, 5, 7, 8, 9: approved 8 and 9 first, then source 1
    assert recalled(window, order=APPROVED_FIRST) == ["CVE-8", "CVE-9", "CVE-1"]
    got = window.recall([1.0, 0.0], 3, -1, order=APPROVED_FIRST)
    assert [r["tier"] for r in got] == [APPROVED, APPROVED, SOURCE]
    assert [r["analysis_id"] for r in got] == [8, 9, 1]


def test_approved_first_window_is_two_k(window):
    # CVE-10 (approved) is the 7th allowed row: outside 2 * 3
    assert "CVE-10" not in recalled(window, order=APPROVED_FIRST)
    # k = 4: the window is 8 allowed rows, all three approved come first
    assert recalled(window, k=4, order=APPROVED_FIRST) == [
        "CVE-8",
        "CVE-9",
        "CVE-10",
        "CVE-1",
    ]
    # k = 1: window 2, no approved row in it
    assert recalled(window, k=1, order=APPROVED_FIRST) == ["CVE-1"]


def test_approved_first_never_readmits_an_excluded_row(window):
    # the rejected approved row 4 and the unapproved flagged row 6 sit inside the window
    for k in (3, 4, 5):
        got = recalled(window, k=k, order=APPROVED_FIRST)
        assert "CVE-4" not in got and "CVE-6" not in got
    # every tier: allowed 1, 2, 3, 5, 7, 8, 9, 10; top 6 = 1, 2, 3, 5, 7, 8
    assert recalled(window, tiers=TIERS, order=APPROVED_FIRST) == [
        "CVE-8",
        "CVE-1",
        "CVE-2",
    ]
    # source only: no approved row can come back
    assert recalled(window, tiers=(SOURCE,), order=APPROVED_FIRST) == [
        "CVE-1",
        "CVE-3",
        "CVE-5",
    ]


# ---------------------------------------------------------------- triage job


class RecordingStore(MemoryStore):
    def __init__(self):
        super().__init__()
        self.recall_calls = []

    def recall(self, embedding, k, exclude_run_id, exclude_pair=None, **kw):
        self.recall_calls.append(kw)
        return super().recall(embedding, k, exclude_run_id, exclude_pair, **kw)


def test_triage_passes_the_recall_order_to_recall():
    inv = inventory_fixture()
    store = RecordingStore()
    go(store, inv, fx.ALL, FakeAssessor(), recall_order=APPROVED_FIRST)
    assert store.recall_calls and all(
        c["order"] == APPROVED_FIRST for c in store.recall_calls
    )
    store = RecordingStore()
    go(store, inv, fx.ALL, FakeAssessor())  # no setting: the default
    assert store.recall_calls and all(
        c["order"] == SIMILARITY for c in store.recall_calls
    )


def test_triage_refuses_an_invalid_recall_order_at_start(monkeypatch):
    for var in ("DATABASE_URL", "PGUSER", "PGPASSWORD", "TRIAGE_RECALL_TIERS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("TRIAGE_RECALL_ORDER", "newest")
    # refused before the credential check, the inventory, the DB, NVD or the model
    with pytest.raises(
        SystemExit, match="TRIAGE_RECALL_ORDER has unknown order newest"
    ):
        triage.main()


def test_triage_main_reads_the_recall_order(monkeypatch):
    import cve_triage.db
    import cve_triage.memory

    seen = {}

    def fake_run(store, inventory, **kw):
        seen["settings"] = kw["settings"]
        return {"digest": ""}

    class FakePg:
        conn = None

        def close(self):
            pass

    monkeypatch.setenv("TRIAGE_RECALL_ORDER", "Approved_First")
    monkeypatch.setenv("TRIAGE_LLM", "off")
    monkeypatch.setenv("TRIAGE_NOTIFY", "off")
    monkeypatch.setenv("TRIAGE_PRINT_DIGEST", "false")
    monkeypatch.setenv("CVE_INVENTORY", str(fx.INVENTORY))
    monkeypatch.setattr(cve_triage.db, "require_agent_credentials", lambda: None)
    monkeypatch.setattr(cve_triage.db, "require_least_privilege", lambda conn: None)
    monkeypatch.setattr(cve_triage.db, "PostgresStore", FakePg)
    monkeypatch.setattr(cve_triage.memory, "FastEmbedder", lambda: None)
    monkeypatch.setattr(triage, "run", fake_run)
    triage.main()
    assert seen["settings"]["recall_order"] == APPROVED_FIRST


# ---------------------------------------------------------------- approvals data file


@pytest.fixture(scope="module")
def frozen():
    return load_frozen()


def recalled_rows(frozen):
    """(case_id, row) for every frozen recalled row."""
    return [
        (line["case_id"], r)
        for line in frozen
        for r in line["inputs"]["recalled_analyses"]
    ]


def key(r):
    return (r["cve_id"], r["host_id"], r["final_priority"], r["date"])


def test_approvals_file_loads_with_reviewer_and_four_keys():
    doc = yaml.safe_load(APPROVALS_FILE.read_text())
    assert doc["reviewed_by"] == "analyst" and doc["reviewed_on"] == "2026-12-18"
    assert len(doc["approvals"]) == 29
    for e in doc["approvals"]:
        assert sorted(e) == ["cve_id", "date", "final_priority", "host_id"]
        assert all(isinstance(v, str) for v in e.values())
    assert load_approvals(APPROVALS_FILE) == [key(e) for e in doc["approvals"]]


def test_every_approval_matches_unconfirmed_frozen_rows_only(frozen):
    approvals = set(load_approvals(APPROVALS_FILE))
    matched = [(cid, r) for cid, r in recalled_rows(frozen) if key(r) in approvals]
    by_key = {}
    for cid, r in matched:
        by_key.setdefault(key(r), []).append((cid, r["tier"]))
    assert set(by_key) == approvals  # every entry matches a frozen row
    # every match that can change is unconfirmed; matching source rows exist but never change
    unconfirmed = {
        k: [cid for cid, t in v if t == UNCONFIRMED] for k, v in by_key.items()
    }
    assert all(unconfirmed.values())
    assert {k: v for k, v in unconfirmed.items() if len(v) > 1} == {
        ("CVE-2026-96172", "dc-ad-01", "P2", "2026-11-30"): ["c12", "c23"]
    }
    # source rows that share all four keys with an approved row (c03-c06)
    shared = sorted(
        cid for cid, t in (x for v in by_key.values() for x in v) if t == SOURCE
    )
    assert shared == ["c03", "c04", "c05", "c06"]


def test_only_the_wrong_c25_c26_rows_stay_unconfirmed(frozen):
    approvals = set(load_approvals(APPROVALS_FILE))
    left = [
        (cid, key(r))
        for cid, r in recalled_rows(frozen)
        if r["tier"] == UNCONFIRMED and key(r) not in approvals
    ]
    assert left == [
        ("c25", ("CVE-2026-96064", "dc-ad-01", "P3", "2026-11-28")),
        ("c26", ("CVE-2025-53843", "fw-edge-01", "P3", "2026-11-28")),
    ]
    assert unmatched_approvals(approvals, frozen) == []


# ---------------------------------------------------------------- eval target


class Spy:
    model = "spy"

    def __init__(self):
        self.received = []

    def __call__(self, cands):
        self.received.extend(cands)
        return []  # no model call; the target records a schema failure


def target_recall(frozen_line, **kw):
    spy = Spy()
    inputs = json.loads(json.dumps(frozen_line["inputs"]))
    out = make_target("model-recall", spy, **kw)(inputs)
    (c,) = spy.received
    return c.recalled, out, inputs


def line(frozen, cid):
    return next(f for f in frozen if f["case_id"] == cid)


def summary(rs):
    return [(r["cve_id"], r["date"], r["tier"]) for r in rs]


def test_approvals_turn_matching_unconfirmed_rows_into_approved(frozen):
    approvals = load_approvals(APPROVALS_FILE)
    rec, out, inputs = target_recall(line(frozen, "c01"), approvals=approvals)
    assert summary(rec) == [
        ("CVE-2026-96064", "2026-11-28", APPROVED),
        ("CVE-2026-105558", "2026-12-01", APPROVED),
        ("CVE-2026-105558", "2026-11-28", SOURCE),
    ]
    assert out["recalled_tiers"] == [APPROVED, APPROVED, SOURCE]
    # the frozen inputs are not changed
    assert [r["tier"] for r in inputs["recalled_analyses"]] == [
        UNCONFIRMED,
        UNCONFIRMED,
        SOURCE,
    ]
    assert [r["tier"] for r in line(frozen, "c01")["inputs"]["recalled_analyses"]] == [
        UNCONFIRMED,
        UNCONFIRMED,
        SOURCE,
    ]


def test_a_source_row_with_the_same_four_keys_never_changes(frozen):
    approvals = load_approvals(APPROVALS_FILE)
    rec, _, _ = target_recall(line(frozen, "c03"), approvals=approvals)
    assert summary(rec) == [
        ("CVE-2026-96157", "2026-11-23", APPROVED),
        ("CVE-2026-122168", "2026-11-23", APPROVED),
        ("CVE-2026-122168", "2026-11-23", SOURCE),
    ]
    rows = line(frozen, "c04")["inputs"]["recalled_analyses"]
    assert [r["tier"] for r in apply_approvals(rows, approvals)] == [
        APPROVED,
        SOURCE,
        APPROVED,
    ]


@pytest.mark.parametrize("cid", ["c25", "c26"])
def test_wrong_c25_c26_rows_stay_out_of_the_prompt(frozen, cid):
    approvals = load_approvals(APPROVALS_FILE)
    for order in RECALL_ORDERS:
        rec, out, _ = target_recall(line(frozen, cid), approvals=approvals, order=order)
        assert all(r["final_priority"] != "P3" or r["tier"] == SOURCE for r in rec)
        assert UNCONFIRMED not in out["recalled_tiers"]
    spy = Spy()
    make_target("model-recall", spy, approvals=approvals, order=APPROVED_FIRST)(
        json.loads(json.dumps(line(frozen, cid)["inputs"]))
    )
    tiers = [r["tier"] for r in prompt_facts(spy.received[0])["recalled_analyses"]]
    assert UNCONFIRMED not in tiers


def test_approved_first_reorders_inside_the_frozen_top_three(frozen):
    approvals = load_approvals(APPROVALS_FILE)
    rec, _, _ = target_recall(
        line(frozen, "c02"), approvals=approvals, order=APPROVED_FIRST
    )
    assert summary(rec) == [
        ("CVE-2026-70120", "2026-12-10", APPROVED),
        ("CVE-2026-70120", "2026-12-03", SOURCE),
        ("CVE-2026-96001", "2026-11-23", SOURCE),
    ]
    rec, _, _ = target_recall(
        line(frozen, "c06"), approvals=approvals, order=APPROVED_FIRST
    )
    assert summary(rec) == [
        ("CVE-2026-118145", "2026-12-06", APPROVED),
        ("CVE-2025-26465", "2026-11-28", SOURCE),
        ("CVE-2026-118145", "2026-12-06", SOURCE),
    ]
    rec, _, _ = target_recall(line(frozen, "c06"), approvals=approvals)
    assert summary(rec) == [
        ("CVE-2025-26465", "2026-11-28", SOURCE),
        ("CVE-2026-118145", "2026-12-06", APPROVED),
        ("CVE-2026-118145", "2026-12-06", SOURCE),
    ]


def test_tiers_and_order_change_the_filter_and_the_order(frozen):
    rec, _, _ = target_recall(line(frozen, "c01"), tiers=TIERS)
    assert summary(rec) == [
        ("CVE-2026-96064", "2026-11-28", UNCONFIRMED),
        ("CVE-2026-105558", "2026-12-01", UNCONFIRMED),
        ("CVE-2026-105558", "2026-11-28", SOURCE),
    ]
    rec, _, _ = target_recall(line(frozen, "c01"), tiers=(UNCONFIRMED,))
    assert [r["tier"] for r in rec] == [UNCONFIRMED, UNCONFIRMED]
    approvals = [("CVE-2026-105558", "dc-ad-01", "P2", "2026-12-01")]
    rec, _, _ = target_recall(
        line(frozen, "c01"), tiers=TIERS, order=APPROVED_FIRST, approvals=approvals
    )
    assert summary(rec) == [
        ("CVE-2026-105558", "2026-12-01", APPROVED),
        ("CVE-2026-96064", "2026-11-28", UNCONFIRMED),
        ("CVE-2026-105558", "2026-11-28", SOURCE),
    ]


def test_a_plain_run_gives_the_same_recalled_rows_as_before(frozen):
    """Without approvals or env settings: the PROJ-9 rule (default tiers, frozen order)."""
    from cve_triage.trust import filter_recall

    for f in frozen:
        rec, _, _ = target_recall(f)
        assert rec == filter_recall(f["inputs"]["recalled_analyses"])


# ---------------------------------------------------------------- eval main


@pytest.fixture
def captured(monkeypatch):
    """main() with the LangSmith run replaced; returns the run_experiment kwargs."""
    calls = []

    def fake_run_experiment(arm, target, **kw):
        calls.append({"arm": arm, "target": target, **kw})
        return {k: 0 for k in eval_run.SUMMARY_KEYS}

    for var in ("TRIAGE_RECALL_TIERS", "TRIAGE_RECALL_ORDER"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(eval_run, "run_experiment", fake_run_experiment)
    monkeypatch.setattr(eval_run, "build_assessor", lambda: Spy())
    return calls


def run_main(argv):
    out, err = io.StringIO(), io.StringIO()
    eval_run.main(argv, out=out, err=err, client=object())
    return out.getvalue(), err.getvalue()


def test_main_records_the_four_metadata_keys_plain(captured):
    _, err = run_main(["--arm", "model-recall"])
    assert err == ""
    assert captured[0]["extra_metadata"] == {
        "recall_tiers": "source,approved",
        "recall_order": "similarity",
        "approvals_file": "none",
        "approvals_count": 0,
    }


def test_main_with_approvals_and_env(captured, monkeypatch, frozen):
    monkeypatch.setenv("TRIAGE_RECALL_ORDER", "APPROVED_FIRST")
    monkeypatch.setenv("TRIAGE_RECALL_TIERS", "source,approved")
    _, err = run_main(["--arm", "model-recall", "--approvals", str(APPROVALS_FILE)])
    assert err == ""
    (call,) = captured
    assert call["extra_metadata"] == {
        "recall_tiers": "source,approved",
        "recall_order": "approved_first",
        "approvals_file": "approvals.yaml",
        "approvals_count": 29,
    }
    # the target main built applies approvals, filter and order
    spy = Spy()
    monkeypatch.setattr(eval_run, "build_assessor", lambda: spy)
    run_main(["--arm", "model-recall", "--approvals", str(APPROVALS_FILE)])
    captured[-1]["target"](json.loads(json.dumps(line(frozen, "c06")["inputs"])))
    assert summary(spy.received[0].recalled)[0] == (
        "CVE-2026-118145",
        "2026-12-06",
        APPROVED,
    )


def test_main_warns_about_unmatched_approvals(captured, tmp_path):
    doc = yaml.safe_load(APPROVALS_FILE.read_text())
    doc["approvals"] += [
        {
            "cve_id": "CVE-2026-96064",
            "host_id": "dc-ad-01",
            "final_priority": "P2",  # wrong priority: matches nothing
            "date": "2026-11-28",
        },
        {
            "cve_id": "CVE-2026-0000",
            "host_id": "nowhere",
            "final_priority": "P1",
            "date": "2026-12-01",
        },
    ]
    path = Path(tmp_path, "stale.yaml")
    path.write_text(yaml.safe_dump(doc))
    _, err = run_main(["--arm", "model-recall", "--approvals", str(path)])
    assert (
        err == "warning: 2 of 31 approvals in stale.yaml match no frozen recalled row\n"
    )
    assert captured[0]["extra_metadata"]["approvals_count"] == 31


def test_main_refuses_an_invalid_order_or_tier(captured, monkeypatch):
    monkeypatch.setenv("TRIAGE_RECALL_ORDER", "newest")
    with pytest.raises(
        SystemExit, match="TRIAGE_RECALL_ORDER has unknown order newest"
    ):
        run_main(["--arm", "model-recall"])
    monkeypatch.delenv("TRIAGE_RECALL_ORDER")
    monkeypatch.setenv("TRIAGE_RECALL_TIERS", "everything")
    with pytest.raises(SystemExit, match="TRIAGE_RECALL_TIERS has unknown tier"):
        run_main(["--arm", "model-recall"])
    assert captured == []


def test_arm_choices_are_unchanged():
    assert eval_run.ARMS == ("rules", "model-no-recall", "model-recall")


def test_run_experiment_merges_the_extra_metadata():
    calls = []

    class Client:
        def list_examples(self, **kw):
            return []

    def fake_evaluate(target, **kw):
        calls.append(kw)
        return []

    eval_run.run_experiment(
        "model-recall",
        lambda i: {},
        client=Client(),
        dataset="d",
        evaluate=fake_evaluate,
        extra_metadata={"recall_order": "approved_first", "approvals_count": 29},
    )
    md = calls[0]["metadata"]
    assert md["arm"] == "model-recall" and md["recall_order"] == "approved_first"
    assert md["approvals_count"] == 29
