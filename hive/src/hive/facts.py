"""One fact: a statement with its details, its source and its times."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

ASSET, CVE, SUPPLIER = "asset", "cve", "supplier"
DOCUMENT, NEWS_ITEM = "document", "news_item"

HAS_PROPERTIES = "has_properties"
ASSESSED_ON, FINDING_STATE = "assessed_on", "finding_state"
PRIORITY_REASON = "priority_reason"
RISK_DECISION, ANALYSIS_APPROVED = "risk_decision", "analysis_approved"
SENT_BY, NAMES, DECIDED = "sent_by", "names", "decided"
ACCESS_GRANTED = "access_granted"

CODE, MODEL, PERSON = "code", "model", "person"  # origin: who produced it
SOURCE, APPROVED, UNCONFIRMED = "source", "approved", "unconfirmed"  # trust tiers
TIERS = (SOURCE, APPROVED, UNCONFIRMED)

INVENTORY, DOCS, NEWS = "inventory", "docs", "news"
SYSTEMS = (INVENTORY, DOCS, CVE, NEWS)  # in the order of the sync

_REF_NUMBER = re.compile(r"#([0-9]{1,18})$")


@dataclass(frozen=True)
class Entity:
    kind: str
    key: str


@dataclass(frozen=True)
class Fact:
    subject: Entity
    predicate: str
    object: Entity | None
    origin: str
    known_at: datetime
    source_system: str
    source_ref: str
    value: dict[str, Any] = field(default_factory=dict)
    valid_from: datetime | None = None
    valid_until: datetime | None = None

    @property
    def content(self) -> dict[str, Any]:
        """What it says, without when it was recorded."""
        statement = [self.subject.kind, self.subject.key, self.predicate]
        if self.object:
            statement += [self.object.kind, self.object.key]
        return {
            "statement": statement,
            "value": self.value,
            "valid_from": _utc(self.valid_from),
            "valid_until": _utc(self.valid_until),
        }

    @property
    def content_hash(self) -> str:
        """SHA-256 over canonical JSON. `known_at` is part of it: a value that changes and later changes
        back is a new fact."""
        text = json.dumps(
            {**self.content, "known_at": _utc(self.known_at)},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(text.encode()).hexdigest()

    @property
    def ref_number(self) -> int:
        """The row number in the source reference; 0 if the row has another key."""
        found = _REF_NUMBER.search(self.source_ref)
        return int(found[1]) if found else 0


@dataclass(frozen=True)
class Known:
    """A stored fact with its trust tier at the time that was asked for."""

    id: int
    fact: Fact
    tier: str


def _utc(at: datetime | None) -> str | None:
    return at.astimezone(UTC).isoformat() if at else None
