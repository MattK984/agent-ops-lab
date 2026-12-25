"""What the shared memory knows about one document: check the answer, apply three fixed rules, show it.

The rules run after decide.py and only if the step so far is `grant`. They can make it `ask` or `manual`,
nothing else, so a wrong or planted fact can never grant access. The model that reads the document never
sees any of this. Stored with the facts of the proposal, and so part of its hash."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict, dataclass, field, replace
from datetime import date, datetime, timedelta
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

from doc_triage import guard
from doc_triage.dates import BERLIN
from doc_triage.decide import ASK, GRANT, MANUAL, TICKET, Decision
from doc_triage.memory import UNUSABLE, Memory, NotAsked, Question, ask
from doc_triage.text import clean, shorten, storable

ANSWERED, NOT_ASKED = "answered", "not asked"
TIERS = ("source", "approved", "unconfirmed")
CONFIRMED = ("source", "approved")  # only these may change the step
STALE_AFTER = timedelta(hours=26)
REJECTED_DAYS = 90
SYNCED = ("inventory", "docs", "cve")  # news has no part in a briefing

BOOKED_RULE = "the asset is already booked at that time; please suggest another time"
EXPLOITED_RULE = "check first: a known exploited flaw is open on this asset"
REJECTED_RULE = "check first: an earlier request was rejected on {}"


# ---------------------------------------------------------------- the answer that counts as one


def _time(value: str) -> str:
    if datetime.fromisoformat(value).tzinfo is None:
        raise ValueError("no time zone")
    return value


def _date(value: str) -> str:
    date.fromisoformat(value)
    return value


Time = Annotated[str, AfterValidator(_time)]
Day = Annotated[str, AfterValidator(_date)]
Number = Annotated[int, Field(ge=0)]
Id = Annotated[str, Field(max_length=100)]  # shown in full, so it needs a limit


class Part(BaseModel):
    """Other keys are allowed and dropped. A missing key or a wrong type makes the answer unusable."""

    model_config = ConfigDict(strict=True, extra="ignore")


class Row(Part):
    """A fact: where it comes from and how far to trust it."""

    source: Id
    tier: Literal["source", "approved", "unconfirmed"]


class Entity(Part):
    key: Id


class KevDate(Part):
    kev_added: Day


class CveRow(Row):
    value: KevDate


class Priority(Part):
    final_priority: Literal["P1", "P2", "P3", "P4"]


class Action(Part):
    recommended_action: str | None


class FindingRow(Row):
    subject: Entity
    object: Entity


class ExploitedRow(FindingRow):
    state: Literal["open", "retired"]
    value: Priority
    untrusted_text: Action
    properties: CveRow
    reason: Row | None


class Count(Part):
    count: Number
    unconfirmed: Number
    first: FindingRow | None


class Exploited(Part):
    count: Number
    unconfirmed: Number
    kev_not_known_or_hidden: Number
    list: list[ExploitedRow]


class ServerExploited(Count):
    kev_not_known_or_hidden: Number


class SupplierName(Part):
    supplier_name: str | None


class Session(Row):
    valid_from: Time | None
    valid_until: Time | None
    untrusted_text: SupplierName


class DocumentValue(Part):
    doc_type: str | None
    next_step: Id | None


class FileName(Part):
    file_name: str


class DocumentRow(Row):
    known_at: Time
    value: DocumentValue
    untrusted_text: FileName


class Verdict(Part):
    decision: Literal["approve", "reject"]


class DecisionRow(Row):
    known_at: Time
    value: Verdict


class Earlier(Part):
    properties: DocumentRow
    decision: DecisionRow | None


class EarlierOnCves(Earlier):
    cves: list[str]


class AssetPart(Part):
    asset: str
    remote_access_server: bool
    open_p1: Count
    known_exploited: Exploited
    access_overlapping: list[Session] | None
    earlier_requests: list[Earlier] | None
    documents_on_cves: list[EarlierOnCves] | None


class ServerPart(Part):
    asset: Id
    found: bool
    open_p1: Count | None
    known_exploited: ServerExploited | None


class SupplierPart(Part):
    unmatched: bool


class Content(Part):
    supplier: SupplierPart | None
    assets: list[AssetPart]
    remote_access_server: ServerPart | None


class Asked(Part):
    model_config = ConfigDict(populate_by_name=True)

    kind: Literal["briefing"]
    as_of: Time | None
    tiers: list[str]
    assets: list[str]
    supplier: str | None
    cves: list[str]
    start: Time | None = Field(alias="from")
    end: Time | None = Field(alias="to")


class Synced(Part):
    last_success: Time | None


class AllSynced(Part):
    inventory: Synced
    docs: Synced
    cve: Synced


class Answer(Part):
    question: Asked
    synced: AllSynced
    found: bool
    not_found: list[str]
    answer: Content | None


def _at(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _answers(a: Answer, asked: Question) -> bool:
    """It is the answer to exactly this question, and no part of it is missing."""
    q = a.question
    if (
        q.as_of is not None
        or sorted(q.tiers) != sorted(TIERS)
        or q.assets != list(asked.assets)
        or q.supplier != asked.supplier
        or q.cves != list(asked.cves)
        or (_at(q.start), _at(q.end)) != (asked.start, asked.end)
    ):
        return False
    content = a.answer
    known = [x.asset for x in content.assets] if content else []
    if sorted(known + a.not_found) != sorted(asked.assets):
        return False
    if content is None or not a.found:
        return content is None and not a.found
    if (content.supplier is None) != (asked.supplier is None):
        return False
    matched = content.supplier is not None and not content.supplier.unmatched
    server = content.remote_access_server
    return all(
        (x.access_overlapping is None) == (asked.start is None)
        and (x.earlier_requests is None) != matched
        and (x.documents_on_cves is None) == (not asked.cves)
        and all(f.object.key == x.asset for f in x.known_exploited.list)
        for x in content.assets
    ) and (server is None or (server.open_p1 is None) != server.found)


# ---------------------------------------------------------------- what is stored


@dataclass(frozen=True)
class Applied:
    """A rule that changed the step, with the source rows it rests on."""

    rule: str  # R1 | R2 | R3
    step: str
    reason: str
    sources: list[str]


@dataclass(frozen=True)
class Known:
    """The memory's part of a proposal."""

    status: str  # answered | not asked
    reason: str | None = None
    # the oldest of inventory, documents and CVE; None: one never loaded
    last_sync: str | None = None
    notes: list[str] = field(default_factory=list)  # about the age, for the operator
    answer: dict[str, Any] | None = None
    step_before: str | None = None  # without the memory
    rules: list[Applied] = field(default_factory=list)

    def as_json(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_json(cls, stored: dict[str, Any]) -> Known:
        return cls(**{**stored, "rules": [Applied(**r) for r in stored["rules"]]})

    @property
    def content(self) -> Content | None:
        return self._checked.answer if self.answer else None

    @property
    def _checked(self) -> Answer:
        return Answer.model_validate(self.answer)


def look_up(memory: Memory, asked: Question, intake: datetime) -> Known:
    """Ask once and check the answer. What is not usable counts as not asked."""
    found = ask(memory, asked)
    if isinstance(found, NotAsked):
        return Known(NOT_ASKED, found.reason)
    try:
        answer = Answer.model_validate(storable(found))
    except (ValidationError, RecursionError):
        return Known(NOT_ASKED, UNUSABLE)
    if not _answers(answer, asked):
        return Known(NOT_ASKED, UNUSABLE)
    last_sync = _last_sync(answer)
    return Known(
        ANSWERED,
        last_sync=last_sync,
        notes=_age(answer, last_sync, intake),
        # only the keys that are checked: nothing else is stored, traced or shown
        answer=answer.model_dump(by_alias=True),
    )


def _last_sync(a: Answer) -> str | None:
    times = [getattr(a.synced, s).last_success for s in SYNCED]
    if any(t is None for t in times):
        return None
    return min(times, key=datetime.fromisoformat)


def _age(a: Answer, last_sync: str | None, intake: datetime) -> list[str]:
    at = _at(last_sync)
    if at is None:
        never = [s for s in SYNCED if getattr(a.synced, s).last_success is None]
        return [f"the memory has never loaded: {', '.join(never)}"]
    notes = []
    if intake - at > STALE_AFTER:
        notes.append("the memory is older than 26 hours")
    if (day := at.astimezone(BERLIN).date()) != intake.astimezone(BERLIN).date():
        notes.append(f"the memory is from {day}, today's sync has not run yet")
    return notes


# ---------------------------------------------------------------- the rules


def _booked(content: Content, asked: Asked) -> list[str]:
    start, end = _at(asked.start), _at(asked.end)
    if start is None or end is None:
        return []
    out = []
    for x in content.assets:
        for s in x.access_overlapping or []:
            first, last = _at(s.valid_from), _at(s.valid_until)
            # touching ends don't overlap; a session without a start or end has no limit there
            if (first is None or first < end) and (last is None or last > start):
                out += [s.source] if s.tier in CONFIRMED else []
    return out


def _exploited(content: Content) -> list[str]:
    """What the rule needs was written by code: the KEV date, and the reason of the same assessment. The
    model's priority and its recommended action play no part."""
    return [
        source
        for x in content.assets
        for f in x.known_exploited.list
        if f.state == "open"
        and f.properties.tier == "source"
        and (f.tier in CONFIRMED or _reason_counts(f))
        for source in (f.properties.source, f.source)
    ]


def _reason_counts(f: ExploitedRow) -> bool:
    r = f.reason
    return r is not None and r.tier == "source" and r.source == f.source


def _rejected(content: Content, intake: datetime) -> list[tuple[date, str]]:
    """Every rejected proposal for a request, whatever its step was: here the decision of the operator
    counts, not the tier of what the model read."""
    today = intake.astimezone(BERLIN).date()
    out = []
    for x in content.assets:
        for r in x.earlier_requests or []:
            d = r.decision
            if d and d.value.decision == "reject" and d.tier in CONFIRMED:
                day = _day(d.known_at)
                if (today - day).days <= REJECTED_DAYS:
                    out.append((day, d.source))
    return out


def _day(value: str) -> date:
    """The calendar day in the plant."""
    return datetime.fromisoformat(value).astimezone(BERLIN).date()


def apply(decision: Decision, known: Known, intake: datetime) -> tuple[Decision, Known]:
    """The step after the memory rules, and the record of the rules that changed it."""
    known = replace(known, step_before=decision.next_step)
    content = known.content
    if decision.next_step != GRANT or content is None:
        return decision, known
    rules = []
    if sources := _exploited(content):
        rules.append(Applied("R2", MANUAL, EXPLOITED_RULE, _unique(sources)))
    if rejected := _rejected(content, intake):
        reason = REJECTED_RULE.format(max(day for day, _ in rejected))
        rules.append(Applied("R3", MANUAL, reason, _unique(s for _, s in rejected)))
    if sources := _booked(content, known._checked.question):
        rules.append(Applied("R1", ASK, BOOKED_RULE, _unique(sources)))
    if not rules:
        return decision, known
    step = rules[0].step  # those of `manual` come first
    problems = [r.reason for r in rules] if step == ASK else []
    decided = Decision(step, "; ".join(r.reason for r in rules), problems)
    return decided, replace(known, rules=rules)


def _unique(sources: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(sources))


# ---------------------------------------------------------------- how it is shown

TITLE = "What we already know"
MAX_LINES = 6  # in a message
NO_SUPPLIER = "the supplier is not known to the memory: no history can be shown"
HIDDEN_LINK = "(not shown: it contains a link)"
COUNTS = 5  # the rank of the lines with a count, after all single facts
STEPS = {"no_action": "no action", "manual": "handle by hand"}


@dataclass(frozen=True)
class Line:
    """One fact with its source rows. `outside`: text that others wrote; only this part is shortened."""

    text: str
    outside: str = ""

    def show(self, limit: int | None = None) -> str:
        text = shorten(self.outside, limit)
        return f"{self.text}: {text}" if text else self.text


def _outside(text: str | None) -> str:
    """Telegram turns addresses into links, so text with one is not shown."""
    text = clean(text or "")
    return HIDDEN_LINK if guard.contains_url(text) else text


def _ref(*rows: Row) -> str:
    return " ".join(f"[{clean(r.source)}, {r.tier}]" for r in rows)


def _when(value: str | None) -> str:
    at = _at(value)
    return f"{at.astimezone(BERLIN):%Y-%m-%d %H:%M}" if at else "not stated"


def head(known: Known, cves: list[str]) -> list[str]:
    """Always shown, above the lines: whether the memory was asked, how old it is, and what is missing."""
    if known.status != ANSWERED:
        return [f"shared memory not asked: {known.reason}"]
    out = [f"Last sync of the shared memory: {_when(known.last_sync)}"]
    if known.last_sync is None:
        out = ["Last sync of the shared memory: not complete"]
    out += [f"⚠️ {n}" for n in known.notes]
    asked = len(known._checked.question.cves)
    if len(cves) > asked:
        out.append(f"asked about the first {asked} of {len(cves)} CVE ids only")
    return out


def lines(known: Known) -> list[Line]:
    """Every fact, the most important first: what made a rule apply; what the memory does not know; other
    known exploited findings and sessions; earlier requests and documents; the counts of open P1."""
    if known.status != ANSWERED or known.answer is None:
        return []
    answer, content = known._checked, known.content
    applied = {s for r in known.rules for s in r.sources}
    ranked: list[tuple[int, Line]] = []

    def add(rank: int, text: str, *rows: Row, outside: str = "") -> None:
        # the last row is that of the fact; a count only names one of the facts it counts
        if rank < COUNTS and rows and rows[-1].source in applied:
            rank = 0
        ranked.append((rank, Line(f"{text} {_ref(*rows)}".rstrip(), outside)))

    unknown = [f"{clean(a)}: not found in the memory" for a in answer.not_found]
    if content is None:
        return [Line(text) for text in unknown]
    if content.supplier is None or content.supplier.unmatched:
        unknown.insert(0, NO_SUPPLIER)
    for text in unknown:
        add(1, text)
    for x in content.assets:
        name = clean(x.asset)
        for f in x.known_exploited.list:
            # what the rule rests on: the reason is of the same assessment, but code wrote it
            by_code = f.tier not in CONFIRMED and _reason_counts(f)
            state = "open" if f.state == "open" else "retired"
            add(
                2,
                f"known exploited flaw {state} on {name}: {clean(f.subject.key)}, in CISA KEV since "
                f"{f.properties.value.kev_added}",
                f.properties,
                f.reason if by_code and f.reason else f,
                outside=_action(f),
            )
        if unclear := x.known_exploited.kev_not_known_or_hidden:
            add(2, f"KEV date not known for {unclear} open findings on {name}")
        for s in x.access_overlapping or []:
            add(
                2,
                f"{name} is booked from {_when(s.valid_from)} to {_when(s.valid_until)}",
                s,
                outside=_outside(s.untrusted_text.supplier_name),
            )
        for d in x.documents_on_cves or []:
            _add_document(add, d, name)
        for r in x.earlier_requests or []:
            text = f"earlier request for {name}: proposal to {_step(r)}"
            add(4, f"{text}{_verdict(r)}", r.decision or r.properties, outside=_file(r))
        server = ", the remote access server" if x.remote_access_server else ""
        add(COUNTS, *_count(x.open_p1, "open P1", name + server))
    if (gateway := content.remote_access_server) is not None:
        name = f"{clean(gateway.asset)}, the remote access server"
        if gateway.open_p1 is None or gateway.known_exploited is None:
            add(COUNTS + 1, f"{name}: not found in the memory")
        else:
            add(COUNTS + 1, *_count(gateway.open_p1, "open P1", name))
            if gateway.known_exploited.count:
                text = "open known exploited findings"
                add(COUNTS + 1, *_count(gateway.known_exploited, text, name))
    return [line for _, line in sorted(ranked, key=lambda r: r[0])]


def _action(f: ExploitedRow) -> str:
    action = _outside(f.untrusted_text.recommended_action)
    return f"next step of the CVE agent ({f.tier}): {action}" if action else ""


def _add_document(add: Any, d: EarlierOnCves, asset: str) -> None:
    about = f"{', '.join(clean(c) for c in d.cves)} on {asset}"
    row = d.decision or d.properties
    if d.properties.value.next_step == TICKET and d.decision:
        verdict = "approved" if d.decision.value.decision == "approve" else "rejected"
        known = "already known: " if verdict == "approved" else ""
        text = f"{known}ticket {verdict} on {_day(d.decision.known_at)}, {about}"
    else:
        text = f"earlier document on {about}: proposal to {_step(d)}{_verdict(d)}"
    add(3, text, row, outside=_file(d))


def _step(d: Earlier) -> str:
    step = clean(d.properties.value.next_step or "none")
    return STEPS.get(step, step)


def _verdict(d: Earlier) -> str:
    if d.decision is None:
        return f" of {_day(d.properties.known_at)}, no decision yet"
    word = "approved" if d.decision.value.decision == "approve" else "rejected"
    return f" {word} on {_day(d.decision.known_at)}"


def _file(d: Earlier) -> str:
    return _outside(d.properties.untrusted_text.file_name)


def _count(c: Count, what: str, where: str) -> tuple[Any, ...]:
    if c.first is None:
        return (f"{c.count} {what} on {where}",)
    text = f"{c.count} {what} on {where} ({c.unconfirmed} unconfirmed), first:"
    return f"{text} {clean(c.first.subject.key)}", c.first


def draft_block(known: Known | None, cves: list[str]) -> list[str]:
    """For drafts that stay in the plant. Never for a reply to a supplier: it would show other companies'
    sessions and the open flaws of the plant."""
    if known is None:
        return []
    return [
        TITLE,
        "",
        *head(known, cves),
        *[f"- {line.show()}" for line in lines(known)],
        "",
    ]
