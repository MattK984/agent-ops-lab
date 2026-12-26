"""How many documents, which steps and decisions, how long a person needed, and what one completed document costs.

    python -m intake.report        # or: ./intake.sh report [--real]

Runs with the role of the worker and only reads. A number that is not known is "unknown" with the reason, never 0."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from statistics import median

import psycopg

from intake import decide, guard, settings
from intake.answer import HAND_WRITTEN
from intake.mode import Mode
from intake.pack import BY_HAND, Pack
from intake.settings import Prices
from intake.store import APPROVE, REJECT, TAKE_OVER, Measured

NO_CALL = "no model was called, the answers were written by hand"
RECORDED = "the answers of a model were recorded earlier, the demo made no call"


def show_duration(time: timedelta) -> str:
    seconds = int(time.total_seconds())
    parts = [
        (seconds // 86400, "d"),
        (seconds // 3600 % 24, "h"),
        (seconds // 60 % 60, "min"),
        (seconds % 60, "s"),
    ]
    first = next((i for i, (n, _) in enumerate(parts) if n), len(parts) - 1)
    return " ".join(f"{n} {unit}" for n, unit in parts[first : first + 2])


def show_dollars(amount: Decimal) -> str:
    """Four digits after the point, more for a small amount, so it never looks like 0."""
    if 0 < amount < Decimal("0.000001"):
        return "less than $0.000001"
    return f"${amount:.4f}" if amount >= Decimal("0.01") else f"${amount:.6f}"


def calls(rows: Sequence[Measured]) -> list[Measured]:
    """Every proposal for which a model was called, also without a usable answer."""
    return [r for r in rows if r.source not in (None, HAND_WRITTEN)]


def with_tokens(rows: Sequence[Measured]) -> tuple[int, int, int]:
    """Calls with a token count, and their tokens in and out."""
    known = [
        (r.input_tokens, r.output_tokens)
        for r in rows
        if r.input_tokens is not None and r.output_tokens is not None
    ]
    return len(known), sum(i for i, _ in known), sum(o for _, o in known)


def _cost_lines(rows: Sequence[Measured], mode: Mode, prices: Prices) -> list[str]:
    called = calls(rows)
    counted, tokens_in, tokens_out = with_tokens(called)
    tokens = f"{tokens_in:,} in, {tokens_out:,} out"
    if not mode.real:
        reason = RECORDED if called else NO_CALL
        return [
            f"Tokens: {f'{tokens} ({RECORDED})' if called else f'none, {NO_CALL}'}",
            f"Cost per completed document: none, {reason}",
        ]
    decided = sum(r.verdict is not None for r in rows)
    problems = [prices.problem] if prices.problem else []
    if not called:
        problems.append("no model was called yet")
    elif not counted:
        problems.append("no call has a token count")
    lines = [f"Tokens: {tokens if counted else f'unknown: {problems[-1]}'}"]
    if problems:
        lines.append(f"Cost of all model calls: unknown: {'; '.join(problems)}")
    else:
        total = prices.cost(tokens_in, tokens_out)
        lines.append(f"Cost of all model calls: {show_dollars(total)}")
    if not decided:
        problems.append("no document has a decision yet")
    lines.append(
        f"Cost per completed document: unknown: {'; '.join(problems)}"
        if problems
        else f"Cost per completed document: {show_dollars(total / decided)} "
        f"({decided} with a decision, failed and rejected answers included)"
    )
    if called and (missing := len(called) - counted):
        lines.append(f"Calls without a token count, not in the cost: {missing}")
    return lines


def render(
    rows: Sequence[Measured], pack: Pack, mode: Mode, prices: Prices, now: datetime
) -> str:
    steps = Counter(r.next_step for r in rows)
    names = [s.name for s in pack.steps] + [BY_HAND]
    names += sorted(set(steps) - set(names))  # of an earlier version of the pack
    verdicts = Counter(r.verdict for r in rows if r.verdict)
    waiting = [r for r in rows if r.verdict is None]
    expired = sum(
        r.next_step != BY_HAND and decide.is_too_old(r.created_at, now) for r in waiting
    )
    seconds = [
        (r.decided_at - r.created_at).total_seconds()
        for r in rows
        if r.decided_at is not None
    ]
    return "\n".join(
        [
            f"Report of {'real use' if mode.real else 'the demo'}",
            f"Documents: {len(rows)}",
            "By step",
            *[f"  {name}: {steps[name]}" for name in names],
            "By decision",
            *[f"  {v}: {verdicts[v]}" for v in (APPROVE, REJECT, TAKE_OVER)],
            f"  open: {len(waiting)}",
            f"  of these expired (over 7 days old, can't be approved any more): {expired}",
            f"Answers rejected by the guard: {sum(r.guard_result == guard.REJECTED for r in rows)}",
            "Median time from reading to decision: "
            + (
                show_duration(timedelta(seconds=median(seconds)))
                if seconds
                else "unknown: no document has a decision yet"
            ),
            *_cost_lines(rows, mode, prices),
        ]
    )


def main() -> None:
    from intake import db

    mode = settings.mode_from_env()
    pack = settings.pack_from_env()
    store = db.PostgresWorkerStore(db.start(db.WORKER, mode))
    try:
        rows = store.measured()
    except psycopg.OperationalError:
        raise SystemExit("error: the connection to the database was lost") from None
    print(render(rows, pack, mode, settings.prices_from_env(), datetime.now(UTC)))


if __name__ == "__main__":
    main()
