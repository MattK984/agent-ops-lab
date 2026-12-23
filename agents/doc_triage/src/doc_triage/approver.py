"""The approver (PROJ-15): the only program that can approve or reject a proposal.

    python -m doc_triage.approver       # started with: ops/doc-approver.sh up

A small service that asks the approval bot for taps (long polling, no open port). It runs as
docs_approver, holds no model key and imports no model code. It cannot write a proposal.

A tap counts only if it comes from DOCS_APPROVER_ID in DOCS_APPROVER_CHAT_ID, names the hash of the stored
proposal, comes within 7 days, and there is no decision yet. Everything else is refused and logged.
Sending the draft and editing the message happen after the commit; `catch_up` finishes what is missing."""

from __future__ import annotations

import os
import re
import signal
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from doc_triage import dates
from doc_triage.decide import GRANT
from doc_triage.log import log
from doc_triage.message import result_line
from doc_triage.outbox import BUTTON_CODES, HASH_CHARACTERS, MAX_AGE, draft_name
from doc_triage.store import (
    APPROVE,
    DRAFT_SENT,
    EDIT_GIVEN_UP,
    MESSAGE_EDITED,
    REJECT,
    REJECT_REASON,
    TAP_REFUSED,
    ApproverStore,
    DecisionRow,
    EventRow,
    OpenWork,
    Reviewed,
)
from doc_triage.telegram import Bot, TelegramError

MAX_REASON = 1000
ERROR_PAUSE = 10  # seconds after a failed call
VERDICTS = {code: verdict for verdict, code in BUTTON_CODES.items()}
_DATA_RE = re.compile(rf"([ar]):([0-9]{{1,18}}):([0-9a-f]{{{HASH_CHARACTERS}}})")

LATE_GRANT = "session start has passed"
LATE_ANSWER = "Session start has passed. Please reject."
REFUSED = "Not accepted."
RECORDED = {APPROVE: "Approved.", REJECT: "Rejected."}


@dataclass(frozen=True)
class Tap:
    update_id: int
    id: str
    user_id: int | None
    chat_id: int | None
    message_id: int | None
    data: str


def _get(value: Any, *keys: str) -> Any:
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


class Approver:
    def __init__(
        self,
        store: ApproverStore,
        bot: Bot,
        approver_id: int,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ):
        self.store = store
        self.bot = bot
        self.approver_id = approver_id
        self.chat_id = int(bot.chat_id)
        self.clock = clock
        self.offset: int | None = None

    # ------------------------------------------------ one round

    def step(self) -> None:
        """Wait for updates, handle them, finish open work. An update is confirmed to Telegram with
        the next call, so only after it is stored."""
        updates = self.bot.get_updates(self.offset)
        for u in updates:
            self.handle(u)
            self.offset = int(u["update_id"]) + 1
        if not updates:
            # All confirmed. After a quiet week Telegram may start again with a lower update id, and an
            # old offset would then skip it.
            self.offset = None
        self.catch_up()

    def handle(self, update: dict[str, Any]) -> None:
        update_id = int(update["update_id"])
        if tap := update.get("callback_query"):
            self._tap(
                Tap(
                    update_id,
                    str(tap.get("id")),
                    _get(tap, "from", "id"),
                    _get(tap, "message", "chat", "id"),
                    _get(tap, "message", "message_id"),
                    str(tap.get("data") or ""),
                )
            )
        elif message := update.get("message"):
            self._reply(update_id, message)

    # ------------------------------------------------ taps

    def _tap(self, tap: Tap) -> None:
        if self.store.seen(tap.update_id):
            self._answer(tap, "Already recorded.")
            return
        verdict, proposal, problem = self._judge(tap)
        if problem is None and proposal is not None and tap.message_id is not None:
            decision = DecisionRow(
                proposal.id,
                proposal.hash,
                verdict,
                self.approver_id,
                tap.message_id,
                tap.update_id,
                self.clock(),
            )
            if self.store.save_decision(decision):
                log(f"proposal={proposal.id} decision={verdict}")
                self._answer(tap, RECORDED[verdict])
                return
            problem = "already decided"
        self._refuse(tap, verdict, proposal, problem or "no message")

    def _judge(self, tap: Tap) -> tuple[str, Reviewed | None, str | None]:
        """The verdict, the proposal if there is one, and why the tap does not count."""
        m = _DATA_RE.fullmatch(tap.data)
        if m is None:
            return "", None, "unknown button"
        verdict = VERDICTS[m[1]]
        proposal = self.store.proposal(int(m[2]))
        if tap.user_id != self.approver_id:
            return verdict, proposal, "wrong user"
        if tap.chat_id != self.chat_id:
            return verdict, proposal, "wrong chat"
        if proposal is None:
            return verdict, None, "unknown proposal"
        if m[3] != proposal.hash[:HASH_CHARACTERS] or not proposal.intact:
            return verdict, proposal, "wrong hash"
        if self.clock() - proposal.created_at > MAX_AGE:
            return verdict, proposal, "older than 7 days"
        if self.store.decision(proposal.id) is not None:
            return verdict, proposal, "already decided"
        if verdict == APPROVE and self._session_started(proposal):
            return verdict, proposal, LATE_GRANT
        return verdict, proposal, None

    def _session_started(self, proposal: Reviewed) -> bool:
        """A grant whose session began before this tap: too late to approve."""
        if proposal.next_step != GRANT:
            return False
        start = dates.parse_local(proposal.facts["fields"]["start"]["value"])
        return start is None or dates.in_berlin(start) < self.clock()

    def _refuse(
        self, tap: Tap, verdict: str, proposal: Reviewed | None, problem: str
    ) -> None:
        self.store.add_event(
            EventRow(
                TAP_REFUSED,
                self.clock(),
                proposal.id if proposal else None,
                {
                    "problem": problem,
                    "verdict": verdict or None,
                    "telegram_user_id": tap.user_id,
                    "chat_id": tap.chat_id,
                    "message_id": tap.message_id,
                },
                tap.update_id,
            )
        )
        log(f"tap refused: {problem} proposal={proposal.id if proposal else '-'}")
        self._answer(tap, LATE_ANSWER if problem == LATE_GRANT else REFUSED)

    def _answer(self, tap: Tap, text: str) -> None:
        """Only for the person who taps. Telegram no longer takes it for an old tap; that is fine."""
        try:
            self.bot.answer_tap(tap.id, text)
        except TelegramError as exc:
            log(str(exc))

    # ------------------------------------------------ the reason for a rejection

    def _reply(self, update_id: int, message: dict[str, Any]) -> None:
        """Every other message is ignored, and its text is not stored."""
        replied_to = _get(message, "reply_to_message", "message_id")
        text = message.get("text")
        if (
            _get(message, "from", "id") != self.approver_id
            or _get(message, "chat", "id") != self.chat_id
            or not isinstance(replied_to, int)
            or not isinstance(text, str)
            or not text.strip()
        ):
            return
        decision = self.store.rejection_of(replied_to)
        now = self.clock()
        if decision is None or now - decision.decided_at > MAX_AGE:
            return
        reason = text.replace("\x00", "").strip()[:MAX_REASON]
        event = EventRow(
            REJECT_REASON, now, decision.proposal_id, {"text": reason}, update_id
        )
        if self.store.add_event(event):
            log(f"proposal={decision.proposal_id} reason for the rejection stored")

    # ------------------------------------------------ after the decision

    def catch_up(self) -> None:
        """Send what was approved and show the result. Each success is stored, so a crash can repeat a
        file but never lose one."""
        for work in self.store.open_work():
            try:
                self._finish(work)
            except TelegramError as exc:
                log(f"proposal={work.proposal.id} will be tried again: {exc}")

    def _finish(self, w: OpenWork) -> None:
        p, d = w.proposal, w.decision
        if w.send_draft:
            self.bot.send_draft(
                draft_name(p.id, p.next_step),
                p.draft.encode(),
                f"Approved: proposal {p.id}. This file is final; you send it.",
            )
            self.store.add_event(EventRow(DRAFT_SENT, self.clock(), p.id))
        if w.edit_message:
            kind = MESSAGE_EDITED
            try:
                self.bot.edit_message(
                    d.message_id,
                    f"{p.message}\n\n{result_line(d.verdict, d.decided_at)}",
                )
            except TelegramError as exc:
                if "message is not modified" in str(exc):
                    pass  # done before a crash
                elif exc.status == 400:
                    # e.g. the operator deleted the message: trying again can't help
                    kind = EDIT_GIVEN_UP
                    log(f"proposal={p.id} message not edited: {exc}")
                else:
                    raise
            self.store.add_event(EventRow(kind, self.clock(), p.id))


def serve(approver: Approver, sleep: Callable[[float], None] = time.sleep) -> None:
    """Until the process is stopped. A failed database call ends it; Docker starts it again."""
    approver.catch_up()
    while True:
        try:
            approver.step()
        except TelegramError as exc:
            log(str(exc))
            sleep(ERROR_PAUSE)


def approver_id_from_env(env: Mapping[str, str]) -> int:
    names = ("DOCS_BOT_TOKEN", "DOCS_APPROVER_ID", "DOCS_APPROVER_CHAT_ID")
    missing = [n for n in names if not (env.get(n) or "").strip()]
    if missing:
        raise SystemExit(f"not set: {', '.join(missing)}")
    for name in names[1:]:
        if not re.fullmatch(r"-?[0-9]{1,18}", env[name].strip()):
            raise SystemExit(f"{name} must be a number")
    return int(env["DOCS_APPROVER_ID"])


def _stop(*_: Any) -> None:
    raise SystemExit(0)


def main() -> None:
    from doc_triage.db import APPROVER, PostgresApproverStore, connect

    # As the container's first process it would ignore SIGTERM: the kill switch must work at once
    signal.signal(signal.SIGTERM, _stop)
    approver_id = approver_id_from_env(os.environ)
    bot = Bot.from_env()
    assert bot is not None  # checked above
    conn = connect(APPROVER)
    try:
        log("approver started")
        serve(Approver(PostgresApproverStore(conn), bot, approver_id))
    finally:
        conn.close()
        log("approver stopped")


if __name__ == "__main__":
    main()
