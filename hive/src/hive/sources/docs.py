"""Document triage: documents with their proposal, the decision of the operator, granted remote access.

`docs.proposals.facts` also holds the technician's name and the quotes. The SQL picks single keys. The name
is read only to keep it out: a sender that contains it is not loaded."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from hive import times
from hive.facts import (
    ACCESS_GRANTED,
    ASSET,
    CODE,
    CVE,
    DECIDED,
    DOCS,
    DOCUMENT,
    HAS_PROPERTIES,
    MODEL,
    NAMES,
    PERSON,
    SENT_BY,
    SUPPLIER,
    Entity,
    Fact,
)
from hive.suppliers import WITHHELD, WITHHELD_NAME, Suppliers
from hive.text import collapse

PASSED = "passed"
ACCESS_REQUEST = "access_request"
GRANT = "grant"

DOCUMENTS_SQL = """
SELECT d.sha256, d.file_name, d.read_at
  FROM docs.documents d
 WHERE NOT EXISTS (SELECT 1 FROM docs.proposals p WHERE p.document_sha256 = d.sha256)
 ORDER BY d.read_at, d.sha256
"""
PROPOSALS_SQL = """
SELECT p.id, p.document_sha256 AS sha256, d.file_name, p.guard_result, p.next_step, p.rule, p.created_at,
       p.facts->>'doc_type' AS doc_type,
       p.facts->'fields'->'sender'->>'value' AS sender,
       p.facts->'fields'->'company'->>'value' AS company,
       p.facts->'fields'->'person'->>'value' AS person,
       p.facts->'fields'->'start'->>'value' AS start,
       p.facts->'fields'->'end'->>'value' AS "end",
       jsonb_path_query_array(p.facts, '$.assets[*].id') AS assets,
       coalesce(p.facts->'cves', '[]') AS cves
  FROM docs.proposals p JOIN docs.documents d ON d.sha256 = p.document_sha256
 ORDER BY p.id
"""
DECISIONS_SQL = (
    "SELECT id, proposal_id, verdict, decided_at FROM docs.decisions ORDER BY id"
)
RELEASES_SQL = "SELECT id, proposal_id, released_at FROM docs.releases ORDER BY id"


@dataclass(frozen=True)
class DocumentRow:
    """A document without a proposal."""

    sha256: str
    file_name: str
    read_at: datetime


@dataclass(frozen=True)
class ProposalRow:
    id: int
    sha256: str
    file_name: str
    guard_result: str
    next_step: str
    rule: str
    created_at: datetime
    doc_type: str | None = None
    sender: str | None = None
    company: str | None = None
    person: str | None = field(default=None, repr=False)
    start: str | None = None
    end: str | None = None
    assets: list[str] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class DecisionRow:
    id: int
    proposal_id: int
    verdict: str  # approve | reject
    decided_at: datetime


@dataclass(frozen=True)
class ReleaseRow:
    id: int
    proposal_id: int
    released_at: datetime


@dataclass(frozen=True)
class DocsRows:
    documents: list[DocumentRow] = field(default_factory=list)
    proposals: list[ProposalRow] = field(default_factory=list)
    decisions: list[DecisionRow] = field(default_factory=list)
    releases: list[ReleaseRow] = field(default_factory=list)


def read(conn: Any) -> DocsRows:
    from psycopg.rows import class_row

    def rows(row_type: Any, sql: str) -> list[Any]:
        with conn.cursor(row_factory=class_row(row_type)) as cur:
            return cur.execute(sql).fetchall()

    return DocsRows(
        rows(DocumentRow, DOCUMENTS_SQL),
        rows(ProposalRow, PROPOSALS_SQL),
        rows(DecisionRow, DECISIONS_SQL),
        rows(ReleaseRow, RELEASES_SQL),
    )


def _names_person(name: str, person: str | None) -> bool:
    """The technician's name is in it, as written or word by word in another order."""
    name, person = collapse(name).casefold(), collapse(person or "").casefold()
    if not person:
        return False
    words = {w.strip(",.;:()") for w in name.split()}
    return person in name or {w.strip(",.;:()") for w in person.split()} <= words


def supplier_name(p: ProposalRow) -> str | None:
    """Who sent it, or None if the document names nobody or the name also names the technician."""
    name = p.company if p.doc_type == ACCESS_REQUEST else p.sender
    if not name or not name.strip() or _names_person(name, p.person):
        return None
    return name


@dataclass(frozen=True)
class Loaded:
    facts: list[Fact]
    names: dict[Entity, str]  # what to call new entities
    unmatched: list[str]  # supplier names that are not in the list


def facts(rows: DocsRows, suppliers: Suppliers) -> Loaded:
    out: list[Fact] = []
    names: dict[Entity, str] = {}
    unmatched: dict[str, str] = {}  # key -> name as first written

    def supplier(name: str) -> Entity:
        entity = Entity(SUPPLIER, suppliers.key(name))
        names.setdefault(entity, suppliers.names.get(entity.key, collapse(name)))
        if suppliers.match(name) is None:
            unmatched.setdefault(entity.key, collapse(name))
        return entity

    for d in rows.documents:
        entity = Entity(DOCUMENT, d.sha256)
        names[entity] = d.file_name
        out.append(_document(entity, d.file_name, CODE, d.read_at, d.sha256))
    for p in rows.proposals:
        entity = Entity(DOCUMENT, p.sha256)
        names[entity] = p.file_name
        out += _proposal(entity, p, supplier)

    proposals = {p.id: p for p in rows.proposals}
    out += [_decision(proposals[d.proposal_id], d) for d in rows.decisions]
    for r in rows.releases:
        p = proposals[r.proposal_id]
        if p.next_step == GRANT:
            name = supplier_name(p)
            if name is None:  # the access must not disappear with the name
                who = Entity(SUPPLIER, WITHHELD)
                names[who] = WITHHELD_NAME
            else:
                who = supplier(name)
            out += [_access(who, asset, p, r) for asset in p.assets]
    return Loaded(out, names, sorted(unmatched.values()))


def _document(
    entity: Entity, file_name: str, origin: str, known_at: datetime, sha256: str
) -> Fact:
    return Fact(
        entity,
        HAS_PROPERTIES,
        None,
        origin,
        known_at,
        DOCS,
        f"docs.documents#{sha256}",
        {
            "doc_type": None,
            "file_name": file_name,
            "sha256": sha256,
            "next_step": None,
            "rule": None,
        },
    )


def _proposal(
    entity: Entity, p: ProposalRow, supplier: Callable[[str], Entity]
) -> list[Fact]:
    """Everything here names the proposal as its source, so an approval of it covers every fact. Without
    a usable model answer only the first fact is left, and code set its next step."""
    read_by_model = p.guard_result == PASSED

    def fact(
        predicate: str, object_: Entity | None, origin: str, value: dict[str, Any]
    ) -> Fact:
        ref = f"docs.proposals#{p.id}"
        return Fact(entity, predicate, object_, origin, p.created_at, DOCS, ref, value)

    out = [
        fact(
            HAS_PROPERTIES,
            None,
            MODEL if read_by_model else CODE,
            {
                "doc_type": p.doc_type if read_by_model else None,
                "file_name": p.file_name,
                "sha256": p.sha256,
                "next_step": p.next_step,
                "rule": p.rule,
            },
        )
    ]
    if not read_by_model:
        return out
    if name := supplier_name(p):
        who = supplier(name)
        unmatched = who.key.startswith("unmatched-")
        value = {"name": name, "unmatched": unmatched}
        out.append(fact(SENT_BY, who, MODEL, value))
    out += [fact(NAMES, Entity(ASSET, a), CODE, {}) for a in p.assets]
    out += [fact(NAMES, Entity(CVE, c), CODE, {}) for c in p.cves]
    return out


def _decision(p: ProposalRow, d: DecisionRow) -> Fact:
    """Without the person: the answer says "operator"."""
    return Fact(
        Entity(DOCUMENT, p.sha256),
        DECIDED,
        None,
        PERSON,
        d.decided_at,
        DOCS,
        f"docs.decisions#{d.id}",
        {"decision": d.verdict, "proposal_id": d.proposal_id},
    )


def _access(who: Entity, asset: str, p: ProposalRow, r: ReleaseRow) -> Fact:
    """`model`: the times were read by the model."""
    return Fact(
        who,
        ACCESS_GRANTED,
        Entity(ASSET, asset),
        MODEL,
        r.released_at,
        DOCS,
        f"docs.releases#{r.id}",
        valid_from=times.local(p.start),
        valid_until=times.local(p.end),
    )
