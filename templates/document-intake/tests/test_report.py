"""The numbers of the report, exact, from a small set of decided and open documents."""

from datetime import timedelta
from decimal import Decimal

import pytest
from support import (
    DOCUMENTS,
    NOW,
    PACK,
    FixedReader,
    MadeReader,
    days,
    folder_with,
    pack_with_recording,
    run_folder,
    signed_in,
)

from intake.mode import DEMO, REAL
from intake.report import render, show_dollars, show_duration
from intake.settings import Prices
from intake.store import MemoryStore

PRICES = Prices(Decimal("1.5"), Decimal(7))
NO_PRICE = Prices(problem="no price in .env (INTAKE_PRICE_INPUT and INTAKE_PRICE_OUTPUT)")  # fmt: skip


class Rejected(FixedReader):
    """An answer of the model that the guard rejects. It is paid all the same."""

    calls_model = True

    def __init__(self):
        super().__init__()
        from intake.answer import Outcome

        raw = {"doc_type": "other", "summary": "Call 555 now.", "fields": {}}
        self.outcome = Outcome(raw, "made-model", input_tokens=500, output_tokens=100)


def report(store, mode=REAL, prices=PRICES, now=NOW, pack=PACK):
    return render(store.measured(), pack, mode, prices, now).splitlines()


@pytest.fixture
def small_set(tmp_path):
    """c01 approved, c05 without an answer in time and taken over, c08 open, x.txt rejected by the guard and open."""
    return fill_small_set(MemoryStore(), tmp_path)


def fill_small_set(worker, tmp_path, review=None):
    late = MadeReader({"c05.txt": "the model gave no answer in time"})
    assert run_folder(worker, DOCUMENTS, late, mode=REAL)[0] == 0
    run_folder(worker, folder_with(tmp_path / "in", {"x.txt": "Hello"}), Rejected(), mode=REAL)  # fmt: skip
    page = signed_in(review or worker, mode=REAL)
    first, second = [p.id for p in page.store.proposals()][:2]
    page.now = NOW + timedelta(minutes=10)
    assert page.decide(first, "approve").status_code == 303
    page.now = NOW + timedelta(minutes=14, seconds=30)
    assert page.decide(second, "take_over").status_code == 303
    return worker


EXPECTED = [
    "Report of real use",
    "Documents: 4",
    "By step",
    "  schedule: 1",
    "  ask: 0",
    "  escalate: 1",
    "  by_hand: 2",
    "By decision",
    "  approve: 1",
    "  reject: 0",
    "  take_over: 1",
    "  open: 2",
    "  of these expired (over 7 days old, can't be approved any more): 0",
    "Answers rejected by the guard: 1",
    "Median time from reading to decision: 12 min 15 s",
    # c01, c08 and the rejected answer
    "Tokens: 2,500 in, 500 out",
    "Cost of all model calls: $0.007250",
    "Cost per completed document: $0.003625 (2 with a decision, failed and rejected answers included)",
    "Calls without a token count, not in the cost: 1",
]


def test_exact_numbers(small_set):
    assert report(small_set) == EXPECTED


def test_expired(small_set):
    text = report(small_set, now=NOW + days(8))
    # the rejected one can still be taken over, so it does not expire
    assert "  of these expired (over 7 days old, can't be approved any more): 1" in text


def test_without_a_price(small_set):
    text = report(small_set, prices=NO_PRICE)
    assert text[15:18] == [
        "Tokens: 2,500 in, 500 out",
        f"Cost of all model calls: unknown: {NO_PRICE.problem}",
        f"Cost per completed document: unknown: {NO_PRICE.problem}",
    ]


def test_without_a_decision():
    store = MemoryStore()
    run_folder(store, reader=MadeReader(), mode=REAL)
    text = report(store)
    assert text[14:] == [
        "Median time from reading to decision: unknown: no document has a decision yet",
        "Tokens: 3,000 in, 600 out",
        "Cost of all model calls: $0.008700",
        "Cost per completed document: unknown: no document has a decision yet",
    ]
    assert report(store, prices=NO_PRICE)[-1] == (
        f"Cost per completed document: unknown: {NO_PRICE.problem}; no document has a decision yet"
    )


def test_only_calls_without_an_answer_are_not_free():
    store = MemoryStore()
    reason = "the model gave no answer in time"
    names = ("c01.txt", "c05.txt", "c08.txt")
    run_folder(store, reader=MadeReader(dict.fromkeys(names, reason)), mode=REAL)
    signed_in(store, mode=REAL).decide(1, "take_over")
    assert report(store)[-4:] == [
        "Tokens: unknown: no call has a token count",
        "Cost of all model calls: unknown: no call has a token count",
        "Cost per completed document: unknown: no call has a token count",
        "Calls without a token count, not in the cost: 3",
    ]


def test_an_empty_database():
    text = report(MemoryStore())
    assert text[1] == "Documents: 0" and not any("$" in line for line in text)
    assert text[-1] == (
        "Cost per completed document: unknown: no model was called yet; no document has a decision yet"
    )


def test_the_demo_never_shows_an_amount(tmp_path):
    store = MemoryStore()
    run_folder(store)
    signed_in(store).decide(1, "approve")
    assert report(store, DEMO)[-2:] == [
        "Tokens: none, no model was called, the answers were written by hand",
        "Cost per completed document: none, no model was called, the answers were written by hand",
    ]
    recorded = pack_with_recording(tmp_path / "pack")
    from intake.answer import StoredAnswers

    store = MemoryStore()
    run_folder(store, recorded.folder / "documents", StoredAnswers.of(recorded), pack=recorded)  # fmt: skip
    signed_in(store, pack=recorded).decide(1, "approve")
    earlier = "the answers of a model were recorded earlier, the demo made no call"
    assert report(store, DEMO, pack=recorded)[-2:] == [
        f"Tokens: 15,000 in, 3,000 out ({earlier})",
        f"Cost per completed document: none, {earlier}",
    ]


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [(0, "0 s"), (59.9, "59 s"), (60, "1 min 0 s"), (3725, "1 h 2 min"), (200000, "2 d 7 h")],
)  # fmt: skip
def test_durations(seconds, expected):
    assert show_duration(timedelta(seconds=seconds)) == expected


@pytest.mark.parametrize(
    ("amount", "expected"),
    [("0.0000004", "less than $0.000001"), ("0.0006", "$0.000600"), ("0.01", "$0.0100"), ("12.34567", "$12.3457")],
)  # fmt: skip
def test_a_small_amount_never_looks_like_nothing(amount, expected):
    assert show_dollars(Decimal(amount)) == expected
