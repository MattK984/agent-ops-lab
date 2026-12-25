"""The six questions as data. No model, no printing: the command line (ask.py) and the MCP server
(mcp_server.py) use the same functions.

Every fact in an answer has the same shape (`_item`): statement, value, tier, source, times. Text that comes
from outside or from a model is kept apart under `untrusted_text`.

Order matters: first the newest facts, then the filter on trust tiers. The other way round, an old confirmed
state would look like the current one. A fact that is only reached through a hidden one is hidden as well."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Any

from hive import times
from hive.facts import (
    ACCESS_GRANTED,
    ANALYSIS_APPROVED,
    ASSESSED_ON,
    ASSET,
    CVE,
    DECIDED,
    DOCUMENT,
    FINDING_STATE,
    HAS_PROPERTIES,
    NAMES,
    NEWS_ITEM,
    PRIORITY_REASON,
    RISK_DECISION,
    SENT_BY,
    SUPPLIER,
    TIERS,
    UNCONFIRMED,
    Entity,
    Known,
)
from hive.memory import OPEN, Finding, Memory, findings
from hive.suppliers import Suppliers

# The inventory has only free text about it; a test checks that the plant has this id
REMOTE_ACCESS_SERVER = "ra-gw-01"
MAX_ASKED = 10  # assets, and CVE ids, in one briefing
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE | re.ASCII)

Answer = dict[str, Any]
PRIORITIES = ("P1", "P2", "P3", "P4")
STALE_AFTER = timedelta(hours=26)
# Third-party text, names, and what a model or a person has written
UNTRUSTED = (
    "recommended_action",
    "actor",
    "risk",
    "options",
    "note",
    "file_name",
    "title",
    "url",
    "name",
)
ACCESS_REQUEST = "access_request"  # doc_type of a document
CVE_ID = "CVE-2024-39570"  # the example in messages
EXPLAIN = "python -m cve_triage.explain {} {}"


@dataclass
class _View:
    """The memory at one time, for one set of trust tiers. Remembers which facts the answer uses."""

    memory: Memory
    suppliers: Suppliers
    as_of: datetime
    tiers: Collection[str]
    used: dict[int, str] = field(default_factory=dict)  # fact id -> tier
    # source row -> its reason, also those that the filter hides
    reasons: dict[str, Known] = field(default_factory=dict)

    def about(self, entities: Iterable[Entity]) -> list[Known]:
        found = self.memory.about(set(entities), self.as_of)
        self.remember_reasons(found)
        return [k for k in found if k.tier in self.tiers]

    def item(self, k: Known) -> Answer:
        self.used[k.id] = k.tier
        return _item(k)

    def remember_reasons(self, facts: Iterable[Known]) -> None:
        self.reasons |= {
            k.fact.source_ref: k for k in facts if k.fact.predicate == PRIORITY_REASON
        }

    def reason(self, assessment: Known) -> Answer:
        """The reason of exactly this assessment, never one of another."""
        k = self.reasons.get(assessment.fact.source_ref)
        shown = k is not None and k.tier in self.tiers
        return {
            "reason": self.item(k) if k and shown else None,
            "reason_hidden": k is not None and not shown,
        }

    def supplier_names(self, keys: Iterable[str]) -> dict[str, str]:
        entities = {Entity(SUPPLIER, key) for key in keys}
        stored = {e.key: name for e, name in self.memory.names(entities).items()}
        return stored | {
            e.key: self.suppliers.names[e.key]
            for e in entities
            if e.key in self.suppliers.names
        }


def _item(k: Known) -> Answer:
    f = k.fact
    return {
        "predicate": f.predicate,
        "subject": {"kind": f.subject.kind, "key": f.subject.key},
        "object": {"kind": f.object.kind, "key": f.object.key} if f.object else None,
        "value": {n: v for n, v in f.value.items() if n not in UNTRUSTED},
        "untrusted_text": {n: v for n, v in f.value.items() if n in UNTRUSTED},
        "origin": f.origin,
        "tier": k.tier,
        "source": f.source_ref,
        "known_at": times.iso(f.known_at),
        "valid_from": times.iso(f.valid_from),
        "valid_until": times.iso(f.valid_until),
    }


def _of(facts: Iterable[Known], predicate: str) -> list[Known]:
    found = [k for k in facts if k.fact.predicate == predicate]
    return sorted(found, key=lambda k: (k.fact.known_at, k.fact.ref_number, k.id))


# ---------------------------------------------------------------- parts of an answer


def _properties(view: _View, facts: Iterable[Known], of: Entity) -> Answer | None:
    found = [k for k in _of(facts, HAS_PROPERTIES) if k.fact.subject == of]
    return view.item(found[-1]) if found else None


def _findings(view: _View, found: Iterable[Finding]) -> Answer:
    """All of them, most urgent first; `open` counts the open ones per priority."""
    ordered = sorted(found, key=lambda f: (f.status != OPEN, f.priority, f.pair))
    return {
        "open": count_open(ordered),
        "list": [
            view.item(f.assessment)
            | {
                "state": f.status,
                "retired_by": view.item(f.retired_by) if f.retired_by else None,
            }
            | view.reason(f.assessment)
            for f in ordered
        ],
    }


def count_open(found: Iterable[Finding]) -> dict[str, int]:
    counts = Counter(f.priority for f in found if f.status == OPEN)
    return {p: counts[p] for p in PRIORITIES}


def moved(value: Answer) -> str | None:
    """What the model did to the rule priority. One that the guard reset is neither."""
    final, rule = value["final_priority"], value["rule_priority"]
    if final == rule:
        return None
    return "raised" if final < rule else "lowered"


def _risk_decisions(view: _View, facts: Iterable[Known]) -> list[Answer]:
    """The decision and its end date. Whether it still holds is decided in one place only, so the answer
    names that command."""
    out = []
    for k in _of(facts, RISK_DECISION):
        assert k.fact.object is not None
        command = EXPLAIN.format(k.fact.subject.key, k.fact.object.key)
        out.append(view.item(k) | {"still_valid_check": command})
    return out


def _documents(view: _View, documents: Collection[Entity]) -> list[Answer]:
    facts = [k for k in view.about(documents) if k.fact.subject in documents]
    out = []
    first = {d: min(_order(k) for k in facts if k.fact.subject == d) for d in documents}
    for document in sorted(documents, key=lambda d: (first[d], d.key)):
        own = [k for k in facts if k.fact.subject == document]
        sent_by, decided = _of(own, SENT_BY), _of(own, DECIDED)
        out.append(
            {
                "document": document.key,
                "properties": _properties(view, own, document),
                "sent_by": _items(view, sent_by)[0] if sent_by else None,
                "names": [view.item(k) for k in _of(own, NAMES)],
                "decision": view.item(decided[-1]) | {"by": "operator"}
                if decided
                else None,
            }
        )
    return out


def _order(k: Known) -> tuple[datetime, int]:
    return k.fact.known_at, k.fact.ref_number


def _items(view: _View, facts: list[Known]) -> list[Answer]:
    """As `item`, with the name of the supplier where a fact points to one."""

    def supplier(k: Known) -> str | None:
        both = (k.fact.subject, k.fact.object)
        return next((e.key for e in both if e and e.kind == SUPPLIER), None)

    names = view.supplier_names({key for k in facts if (key := supplier(k))})
    out = []
    for k in facts:
        item = view.item(k)
        if key := supplier(k):
            item["untrusted_text"]["supplier_name"] = names.get(key, key)
        out.append(item)
    return out


def _access(view: _View, facts: Iterable[Known]) -> list[Answer]:
    granted = sorted(
        _of(facts, ACCESS_GRANTED),
        key=lambda k: (k.fact.valid_from or k.fact.known_at, k.id),
    )
    out = []
    for k, item in zip(granted, _items(view, granted)):
        start, end = k.fact.valid_from, k.fact.valid_until
        session = "current"
        if end and end <= view.as_of:
            session = "past"
        elif start and start > view.as_of:
            session = "upcoming"
        out.append(item | {"session": session})
    return out


def _news(view: _View, cve_facts: Iterable[Known]) -> list[Answer]:
    """The news items that name one of these CVEs."""
    items = {k.fact.subject for k in cve_facts if k.fact.subject.kind == NEWS_ITEM}
    facts = view.about(items)
    return [
        {
            "news_item": item.key,
            "properties": _properties(view, facts, item),
            "names": [
                view.item(k) for k in _of(facts, NAMES) if k.fact.subject == item
            ],
        }
        for item in sorted(items, key=lambda e: int(e.key))
    ]


def _naming(facts: Iterable[Known], kind: str) -> set[Entity]:
    return {k.fact.subject for k in _of(facts, NAMES) if k.fact.subject.kind == kind}


# ---------------------------------------------------------------- the first five questions

OVERVIEW = (HAS_PROPERTIES, ASSESSED_ON, FINDING_STATE, SENT_BY, ACCESS_GRANTED)


def _overview(view: _View, facts: list[Known]) -> Answer:
    """`facts`: the newest of every kind in OVERVIEW, before the filter on tiers."""
    shown = [k for k in facts if k.tier in view.tiers]
    states = list(findings(shown).values())
    for f in states:  # also those that only count
        view.item(f.assessment)
        if f.retired_by:
            view.item(f.retired_by)
    p1 = _open_p1(
        view,
        facts,
        [f.assessment for f in states if f.status == OPEN and f.priority == "P1"],
    )
    return {
        "open": count_open(states),
        "assets": _asset_list(view, facts, shown, states),
        "p1": {
            "in_kev": sum(_kev(i) is not None for i in p1),
            "kev_not_known_or_hidden": sum(i["properties"] is None for i in p1),
            "raised_by_model": sum(moved(i["value"]) == "raised" for i in p1),
        },
        "open_p1": p1,
        "suppliers": _supplier_list(view, shown),
    }


def _open_p1(view: _View, facts: list[Known], p1: list[Known]) -> list[Answer]:
    """Known exploited first (newest KEV date), then the higher CVSS, then the newest assessment, then the
    ids. Those without properties come last: the order never uses a hidden value."""
    stored = {k.fact.subject: k for k in _of(facts, HAS_PROPERTIES)}

    def entry(k: Known) -> Answer:
        about = stored.get(k.fact.subject)
        shown = about is not None and about.tier in view.tiers
        return _without_action(view.item(k)) | {
            "properties": view.item(about) if about and shown else None,
            "properties_hidden": about is not None and not shown,
        }

    def urgency(both: tuple[Known, Answer]) -> tuple[Any, ...]:
        k, item = both
        kev = _kev(item)
        cvss = item["properties"] and item["properties"]["value"]["cvss"]
        return (
            item["properties"] is None,
            -date.fromisoformat(kev).toordinal() if kev else 0,
            cvss is None,
            -(cvss or 0),
            times.FOREVER - k.fact.known_at,
            item["subject"]["key"],
            item["object"]["key"],
        )

    return [i for _, i in sorted(((k, entry(k)) for k in p1), key=urgency)]


def _kev(p1: Answer) -> str | None:
    return p1["properties"] and p1["properties"]["value"]["kev_added"]


def _asset_list(
    view: _View, facts: list[Known], shown: list[Known], states: list[Finding]
) -> list[Answer]:
    """Every asset with properties or a finding, most open P1 first, then P2, then id."""
    stored, visible = (
        {
            k.fact.subject.key: k
            for k in _of(known, HAS_PROPERTIES)
            if k.fact.subject.kind == ASSET
        }
        for known in (facts, shown)
    )
    found: dict[str, list[Finding]] = {asset: [] for asset in visible}
    for f in states:
        found.setdefault(f.pair[1], []).append(f)
    assets = [
        {
            "asset": asset,
            "properties": view.item(visible[asset]) if asset in visible else None,
            "properties_hidden": asset in stored and asset not in visible,
            "open": count_open(of_asset),
        }
        for asset, of_asset in found.items()
    ]
    return sorted(
        assets, key=lambda a: (-a["open"]["P1"], -a["open"]["P2"], a["asset"])
    )


def _supplier_list(view: _View, shown: Iterable[Known]) -> list[Answer]:
    """From the facts that name a supplier, so the time and the tiers apply; oldest fact first."""
    named: dict[str, list[Known]] = {}
    for k in _ordered(
        k for k in shown if k.fact.predicate in (SENT_BY, ACCESS_GRANTED)
    ):
        for e in (k.fact.subject, k.fact.object):
            if e and e.kind == SUPPLIER:
                named.setdefault(e.key, []).append(k)
    names = view.supplier_names(named)
    return [
        {
            "supplier": key,
            "untrusted_text": {"supplier_name": names.get(key, key)},
            "named_by": [view.item(k) for k in named[key]],
        }
        for key in sorted(named)
    ]


def _ordered(facts: Iterable[Known]) -> list[Known]:
    """Oldest first. Never by the id of the memory: it depends on the order of loading."""
    return sorted(
        facts,
        key=lambda k: (
            *_order(k),
            k.fact.subject.key,
            k.fact.object and k.fact.object.key or "",
        ),
    )


def _without_action(item: Answer) -> Answer:
    text = {
        n: v for n, v in item["untrusted_text"].items() if n != "recommended_action"
    }
    return item | {"untrusted_text": text}


def _asset(view: _View, entity: Entity) -> Answer:
    facts = view.about([entity])
    states = list(findings(facts).values())
    open_cves = [Entity(CVE, f.pair[0]) for f in states if f.status == OPEN]
    return {
        "properties": _properties(view, facts, entity),
        "findings": _findings(view, states),
        "risk_decisions": _risk_decisions(view, facts),
        "documents": _documents(view, _naming(facts, DOCUMENT)),
        "access_granted": _access(view, facts),
        "news": _news(view, view.about(open_cves)),
    }


def _cve(view: _View, entity: Entity) -> Answer:
    facts = view.about([entity])
    return {
        "properties": _properties(view, facts, entity),
        "findings": _findings(view, findings(facts).values()),
        "risk_decisions": _risk_decisions(view, facts),
        "approvals": [view.item(k) for k in _of(facts, ANALYSIS_APPROVED)],
        "documents": _documents(view, _naming(facts, DOCUMENT)),
        "news": _news(view, facts),
    }


def _supplier(view: _View, entity: Entity) -> Answer:
    facts = view.about([entity])
    documents = _documents(view, {k.fact.subject for k in _of(facts, SENT_BY)})
    access = _access(view, facts)
    links: dict[str, list[Answer]] = {}  # asset -> the facts that connect it
    for item in [n for d in documents for n in d["names"]] + access:
        if item["object"]["kind"] == ASSET:
            links.setdefault(item["object"]["key"], []).append(item)
    states = findings(view.about(Entity(ASSET, a) for a in links)).values()
    return {
        "untrusted_text": {
            "supplier_name": view.supplier_names([entity.key]).get(entity.key)
        },
        "documents": documents,
        "assets": [
            {
                "asset": asset,
                "linked_by": links[asset],
                "open_p1": _findings(
                    view,
                    [
                        f
                        for f in states
                        if f.pair[1] == asset
                        and f.status == OPEN
                        and f.priority == "P1"
                    ],
                )["list"],
            }
            for asset in sorted(links)
        ],
        "access_granted": access,
    }


# ---------------------------------------------------------------- the sixth question: a briefing


def is_cve_id(text: str) -> bool:
    return _CVE_ID.fullmatch(text) is not None


@dataclass(frozen=True)
class Briefing:
    """What a briefing is about. `create` checks it; the text of its ValueError is for the caller."""

    assets: tuple[str, ...]
    supplier: str | None = None  # id, name or alias
    cves: tuple[str, ...] = ()
    start: datetime | None = None
    end: datetime | None = None

    @classmethod
    def create(
        cls,
        assets: Collection[str],
        supplier: str | None = None,
        cves: Collection[str] = (),
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> Briefing:
        if not 1 <= len(assets) <= MAX_ASKED:
            raise ValueError(f"a briefing takes 1 to {MAX_ASKED} assets")
        if len(cves) > MAX_ASKED:
            raise ValueError(f"a briefing takes at most {MAX_ASKED} CVE ids")
        if not all(a.strip() for a in assets) or (
            supplier is not None and not supplier.strip()
        ):
            raise ValueError("an asset or supplier must not be empty")
        if wrong := [c for c in cves if not is_cve_id(c)]:
            raise ValueError(f"{wrong[0]!r} is not a CVE id; use for example {CVE_ID}")
        if (start is None) != (end is None):
            raise ValueError("from and to need each other: give both or neither")
        if start and end and end <= start:
            raise ValueError("to must be later than from")
        return cls(
            tuple(dict.fromkeys(assets)),
            supplier,
            tuple(dict.fromkeys(c.upper() for c in cves)),
            start,
            end,
        )


def _briefing(view: _View, asked: Briefing, known: Collection[str]) -> Answer:
    """`known`: the assets that the memory knows, also if the filter on tiers hides them. Everything is read
    with few questions to the database: an agent waits for the answer."""
    supplier = view.suppliers.find(asked.supplier) if asked.supplier else None
    server = Entity(ASSET, REMOTE_ACCESS_SERVER)
    entities = {server, *(Entity(ASSET, a) for a in asked.assets)}
    entities |= {Entity(CVE, c) for c in asked.cves}
    entities |= {Entity(SUPPLIER, supplier)} if supplier else set()
    facts = view.about(entities)

    def of(entity: Entity) -> list[Known]:
        return [k for k in facts if entity in (k.fact.subject, k.fact.object)]

    sent = {
        k.fact.subject
        for k in _of(facts, SENT_BY)
        if supplier and k.fact.object == Entity(SUPPLIER, supplier)
    }
    about_cves: dict[Entity, list[str]] = {}  # document -> the CVEs asked for
    for cve in asked.cves:
        for document in _naming(of(Entity(CVE, cve)), DOCUMENT):
            about_cves.setdefault(document, []).append(cve)
    named = {a: _naming(of(Entity(ASSET, a)), DOCUMENT) for a in known}
    relevant = set().union(*named.values()) & (sent | about_cves.keys())
    documents = _short_documents(view, relevant)
    urgent = _urgent(view, facts, entities)

    def asset(key: str) -> Answer:
        own = [d for d in documents if Entity(DOCUMENT, d["document"]) in named[key]]
        p1, exploited = urgent(key)
        return {
            "asset": key,
            "remote_access_server": key == REMOTE_ACCESS_SERVER,
            "open_p1": _count(p1),
            "known_exploited": exploited,
            "access_overlapping": _overlapping(view, of(Entity(ASSET, key)), asked),
            "earlier_requests": [
                d
                for d in own
                if Entity(DOCUMENT, d["document"]) in sent and _is_request(d)
            ]
            if supplier
            else None,
            "documents_on_cves": [
                d | {"cves": sorted(about_cves[Entity(DOCUMENT, d["document"])])}
                for d in own
                if Entity(DOCUMENT, d["document"]) in about_cves
            ]
            if asked.cves
            else None,
        }

    def remote_access_server() -> Answer:
        """Only its counts: every session goes through it."""
        p1, exploited = urgent(REMOTE_ACCESS_SERVER)
        found = bool(view.memory.about([server], view.as_of))
        return {
            "asset": REMOTE_ACCESS_SERVER,
            "found": found,
            "open_p1": _count(p1) if found else None,
            "known_exploited": _count(exploited.pop("list")) | exploited
            if found
            else None,
        }

    return {
        "supplier": {
            "id": supplier,
            "unmatched": supplier is None,
            "untrusted_text": {
                "supplier_name": view.suppliers.names[supplier] if supplier else None
            },
        }
        if asked.supplier
        else None,
        "assets": [asset(key) for key in asked.assets if key in known],
        "remote_access_server": None
        if REMOTE_ACCESS_SERVER in asked.assets
        else remote_access_server(),
    }


def _short_documents(view: _View, documents: Collection[Entity]) -> list[Answer]:
    """What each one was and what the operator decided, newest first. Shorter than `_documents`: a program
    needs the whole answer, and a supplier can have many requests."""
    facts = view.about(documents) if documents else []
    out = []
    for k in _ordered(k for k in facts if k.fact.predicate == HAS_PROPERTIES)[::-1]:
        decided = [d for d in _of(facts, DECIDED) if d.fact.subject == k.fact.subject]
        out.append(
            {
                "document": k.fact.subject.key,
                "properties": view.item(k),
                "decision": view.item(decided[-1]) if decided else None,
            }
        )
    return out


def _is_request(document: Answer) -> bool:
    return document["properties"]["value"]["doc_type"] == ACCESS_REQUEST


def _urgent(
    view: _View, facts: list[Known], entities: Collection[Entity]
) -> Callable[[str], tuple[list[Answer], Answer]]:
    """Per asset: the open P1, and the open findings whose CVE is in CISA KEV, both in the order of the
    overview. A finding without a KEV date that can be seen is counted: it must not read as "not in KEV"."""
    assets = {e.key for e in entities if e.kind == ASSET}
    still_open = [
        f for f in findings(facts).values() if f.status == OPEN and f.pair[1] in assets
    ]
    cves = {Entity(CVE, f.pair[0]) for f in still_open}
    about = view.memory.about(cves, view.as_of) if cves else []
    seen = {
        k.fact.subject.key: k.fact.value["kev_added"]
        for k in _of(about, HAS_PROPERTIES)
        if k.tier in view.tiers
    }

    def of(asset: str) -> tuple[list[Answer], Answer]:
        own = [f for f in still_open if f.pair[1] == asset]
        p1 = _open_p1(view, about, [f.assessment for f in own if f.priority == "P1"])
        exploited = {
            f.assessment.fact.source_ref: f.assessment
            for f in own
            if seen.get(f.pair[0])
        }
        listed = [
            view.item(exploited[i["source"]])
            | {"state": OPEN, "properties": i["properties"]}
            | view.reason(exploited[i["source"]])
            for i in _open_p1(view, about, list(exploited.values()))
        ]
        return p1, _tiers_of(listed) | {
            "kev_not_known_or_hidden": sum(f.pair[0] not in seen for f in own),
            "list": listed,
        }

    return of


def _tiers_of(items: list[Answer]) -> Answer:
    return {
        "count": len(items),
        "unconfirmed": sum(i["tier"] == UNCONFIRMED for i in items),
    }


def _count(items: list[Answer]) -> Answer:
    """A count has no source row of its own, so it names the most urgent finding with its row."""
    first = (
        {n: v for n, v in items[0].items() if not n.startswith("properties")}
        if items
        else None
    )
    return _tiers_of(items) | {"first": first}


def _overlapping(
    view: _View, facts: Iterable[Known], asked: Briefing
) -> list[Answer] | None:
    """Sessions that share time with the one asked for; touching ends share none. None: no time asked."""
    start, end = asked.start, asked.end
    if start is None or end is None:
        return None
    return _access(
        view,
        [
            k
            for k in _of(facts, ACCESS_GRANTED)
            if (k.fact.valid_from is None or k.fact.valid_from < end)
            and (k.fact.valid_until is None or k.fact.valid_until > start)
        ],
    )


@dataclass(frozen=True)
class Asker:
    """Asks the memory. `as_of`: only what was known at that time. `tiers`: hide every other fact."""

    memory: Memory
    suppliers: Suppliers
    now: datetime
    as_of: datetime | None = None
    tiers: Collection[str] = TIERS

    def overview(self) -> Answer:
        head = self._head("overview", None)
        facts = self.memory.newest_of(OVERVIEW, self.as_of or self.now)
        if not facts:
            return head | {"found": False, "answer": None}
        return self._found(head, lambda view: _overview(view, facts))

    def asset(self, asset_id: str) -> Answer:
        return self._about(Entity(ASSET, asset_id), _asset)

    def cve(self, cve_id: str) -> Answer:
        return self._about(Entity(CVE, cve_id.upper()), _cve)

    def supplier(self, id_or_name: str) -> Answer:
        key = self.suppliers.lookup(id_or_name)
        found = self._about(Entity(SUPPLIER, key), _supplier)
        if not found["found"]:  # a name that is not in the list, but in the memory
            found = self._about(
                Entity(SUPPLIER, self.suppliers.key(id_or_name)), _supplier
            )
        if not found["found"]:
            found["question"]["id"] = id_or_name
        return found

    def changes(self, since: datetime) -> Answer:
        """Every fact recorded after `since`, oldest first, also those that are already replaced. A reason
        is part of its assessment."""
        facts = self.memory.between(since, self.as_of or self.now)
        view = _View(self.memory, self.suppliers, self.as_of or self.now, self.tiers)
        view.remember_reasons(facts)
        listed = [
            k
            for k in facts
            if k.tier in self.tiers and k.fact.predicate != PRIORITY_REASON
        ]
        shown = [
            i | view.reason(k) if k.fact.predicate == ASSESSED_ON else i
            for k, i in zip(listed, _items(view, listed))
        ]
        missing = [k for k in facts if k.id not in view.used]
        hidden = sum(k.tier not in self.tiers for k in missing)
        head = self._head("changes", None) | {"found": True}
        head["question"]["since"] = times.iso(since)
        head["hidden"] = {"facts": hidden, "depending": len(missing) - hidden}
        return head | {"answer": {"facts": shown}}

    def briefing(self, asked: Briefing) -> Answer:
        """Facts for one decision, never advice. Found if the memory knows at least one of the assets."""
        head = self._head("briefing", None)
        head["question"] |= {
            "assets": list(asked.assets),
            "supplier": asked.supplier,
            "cves": list(asked.cves),
            "from": times.iso(asked.start),
            "to": times.iso(asked.end),
        }
        as_of = self.as_of or self.now
        found = self.memory.about([Entity(ASSET, a) for a in asked.assets], as_of)
        named = {e.key for k in found for e in (k.fact.subject, k.fact.object) if e}
        known = [a for a in asked.assets if a in named]
        head["not_found"] = [a for a in asked.assets if a not in known]
        if not known:
            return head | {"found": False, "answer": None}
        return self._found(head, lambda view: _briefing(view, asked, known))

    def _about(
        self, entity: Entity, build: Callable[[_View, Entity], Answer]
    ) -> Answer:
        as_of = self.as_of or self.now
        head = self._head(entity.kind, entity.key)
        if not self.memory.about([entity], as_of):
            return head | {"found": False, "answer": None}
        return self._found(head, lambda view: build(view, entity))

    def _found(self, head: Answer, build: Callable[[_View], Answer]) -> Answer:
        """The answer, and how many facts the filter on tiers hides."""
        as_of = self.as_of or self.now
        shown = _View(self.memory, self.suppliers, as_of, self.tiers)
        answer = build(shown)
        hidden = depending = 0
        if set(self.tiers) != set(TIERS):
            full = _View(self.memory, self.suppliers, as_of, TIERS)
            build(full)
            missing = [t for i, t in full.used.items() if i not in shown.used]
            hidden = sum(t not in self.tiers for t in missing)
            depending = len(missing) - hidden
        head["hidden"] = {"facts": hidden, "depending": depending}
        return head | {"found": True, "answer": answer}

    def _head(self, kind: str, key: str | None) -> Answer:
        synced = self.memory.last_syncs()
        return {
            "question": {
                "kind": kind,
                "id": key,
                "as_of": times.iso(self.as_of),
                "tiers": [t for t in TIERS if t in self.tiers],
            },
            "synced": {
                system: {
                    "last_success": times.iso(at),
                    "old": at is None or self.now - at > STALE_AFTER,
                }
                for system, at in synced.items()
            },
            "hidden": {"facts": 0, "depending": 0},
        }
