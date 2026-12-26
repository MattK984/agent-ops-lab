"""The one way to a decision. Knows nothing about the page: another channel would call `decide` too.

What it refuses is stored with the reason. The database checks the most important rules once more."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from intake import dates
from intake.mode import Mode
from intake.pack import BY_HAND, Pack
from intake.store import (
    APPROVE,
    REJECT,
    TAKE_OVER,
    Decision,
    Proposal,
    RefusedDecision,
    ReviewStore,
)
from intake.text import shorten, storable

MAX_AGE = timedelta(days=7)
MAX_REASON = 1000
LARGEST_ID = 2**63 - 1  # bigint

ALREADY_DECIDED = "This proposal has been decided already."
TOO_OLD = "This proposal is older than 7 days and can't be approved any more."
START_PASSED = "The planned start has passed, so this can't be approved any more."
CHANGED = "The proposal is not the one you saw. Open it again and check it."
NO_REASON = "Please give a reason when you reject."
REASON_TOO_LONG = f"The reason is longer than {MAX_REASON:,} characters."


@dataclass(frozen=True)
class Outcome:
    problem: str | None = None  # one sentence; None: the decision is stored

    @property
    def stored(self) -> bool:
        return self.problem is None


def verdicts_for(proposal: Proposal) -> tuple[str, ...]:
    return (TAKE_OVER,) if proposal.next_step == BY_HAND else (APPROVE, REJECT)


def is_too_old(created_at: datetime, now: datetime) -> bool:
    return now - created_at > MAX_AGE


def why_not_approve(
    pack: Pack, proposal: Proposal, now: datetime, mode: Mode
) -> str | None:
    """The two limits that hold for an approval only: it releases something, the others don't."""
    if is_too_old(proposal.created_at, now):
        return TOO_OLD
    step = pack.step(proposal.next_step)
    if step is not None and step.must_lie_ahead is not None:
        # The demo takes the fixed clock of the proposal, so it stays usable. In real use a time that has passed
        # since the document was read counts as well
        clock = now if mode.real else proposal.clock
        given = proposal.facts["fields"].get(step.must_lie_ahead)
        at = dates.parse_local(given["value"]) if given else None
        if at is None or dates.earliest(at) <= clock:
            return START_PASSED
    return None


def _problem(
    pack: Pack,
    proposal: Proposal,
    proposal_hash: str,
    verdict: str,
    reason: str,
    now: datetime,
    mode: Mode,
) -> str | None:
    if proposal.decision is not None:
        return ALREADY_DECIDED
    if proposal_hash != proposal.hash or not proposal.intact:
        return CHANGED
    if verdict not in verdicts_for(proposal):
        return "This decision is not possible for this proposal."
    if verdict == REJECT and not reason:
        return NO_REASON
    if len(reason) > MAX_REASON:
        return REASON_TOO_LONG
    return why_not_approve(pack, proposal, now, mode) if verdict == APPROVE else None


def decide(
    store: ReviewStore,
    pack: Pack,
    now: datetime,
    *,
    mode: Mode,
    proposal_id: int,
    proposal_hash: str,
    verdict: str,
    person: str,
    reason: str = "",
) -> Outcome:
    """Store the decision, and for an approval the release with it, or say in one sentence why not."""
    reason = str(storable(reason)).strip()
    known = 0 < proposal_id <= LARGEST_ID
    proposal = store.proposal(proposal_id) if known else None
    if proposal is None:
        problem: str | None = f"There is no proposal {proposal_id}."
    else:
        problem = _problem(pack, proposal, proposal_hash, verdict, reason, now, mode)
    if problem is None:
        row = Decision(proposal_id, proposal_hash, verdict, person, reason or None, now)
        if store.save_decision(row):
            return Outcome()
        problem = ALREADY_DECIDED  # somebody was faster
    store.save_refused_decision(
        RefusedDecision(
            proposal_id if proposal else None,
            shorten(str(storable(verdict)), 40),
            person,
            problem,
            now,
        )
    )
    return Outcome(problem)
