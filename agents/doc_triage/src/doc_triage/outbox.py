"""Send stored proposals: the document and the draft as one group, then the message with the buttons as
a reply to it, so the operator can only tap once everything has arrived."""

from __future__ import annotations

from datetime import datetime, timedelta

from doc_triage.log import log
from doc_triage.store import APPROVE, REJECT, AgentStore, Outgoing
from doc_triage.telegram import Bot, TelegramError

MAX_AGE = timedelta(days=7)  # then a proposal can no longer be approved
BUTTON_CODES = {APPROVE: "a", REJECT: "r"}
HASH_CHARACTERS = 16


def button_data(verdict: str, proposal_id: int, proposal_hash: str) -> str:
    """At most 64 bytes, a limit of Telegram."""
    return f"{BUTTON_CODES[verdict]}:{proposal_id}:{proposal_hash[:HASH_CHARACTERS]}"


def draft_name(proposal_id: int, next_step: str) -> str:
    return f"proposal-{proposal_id}-{next_step}.txt"


def send(bot: Bot, o: Outgoing) -> int:
    """Returns the id of the message with the buttons. If a later part fails, a retry sends all parts
    again: a duplicate beats a gap."""
    group = bot.send_files(
        [
            (o.document_name, o.document_text.encode()),
            (draft_name(o.proposal_id, o.next_step), o.draft.encode()),
        ]
    )
    buttons = {
        "✅ Approve": button_data(APPROVE, o.proposal_id, o.hash),
        "❌ Reject": button_data(REJECT, o.proposal_id, o.hash),
    }
    return bot.send_proposal(o.message, group, buttons)


def flush(
    store: AgentStore, bot: Bot, now: datetime, proposal_id: int | None = None
) -> int:
    """One attempt for every unsent message, oldest first, or only for one proposal. Returns how many
    did not arrive."""
    undelivered = 0
    for o in store.pending():
        if proposal_id not in (None, o.proposal_id):
            continue
        if now - o.created_at > MAX_AGE:
            store.record_send(o.id, now, give_up=True)
            log(f"proposal={o.proposal_id} never delivered in 7 days, given up")
            undelivered += 1
            continue
        try:
            message_id = send(bot, o)
        except TelegramError as exc:
            store.record_send(o.id, now, error=str(exc))
            log(f"proposal={o.proposal_id} not sent, stays pending: {exc}")
            undelivered += 1
            continue
        store.record_send(o.id, now, message_id=message_id)
    return undelivered
