"""Supplier names, from a list kept by hand (hive/suppliers.yaml). A name matches or it doesn't: no
similar names, no model."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

import yaml

from hive.text import collapse

DEFAULT_FILE = "/app/suppliers.yaml"
WITHHELD = "withheld"  # the source gives a name that also names a person
WITHHELD_NAME = "(name withheld)"


def _norm(name: str) -> str:
    return collapse(name).casefold()


@dataclass(frozen=True)
class Suppliers:
    names: dict[str, str]  # id -> name
    ids: dict[str, str]  # normalised name or alias -> id

    @classmethod
    def load(cls, path: Path) -> Suppliers:
        names: dict[str, str] = {}
        ids: dict[str, str] = {}
        for s in yaml.safe_load(path.read_text(encoding="utf-8"))["suppliers"]:
            if s["id"] in names or s["id"] == WITHHELD:
                raise SystemExit(f"{path.name}: supplier id {s['id']!r} is taken")
            names[s["id"]] = s["name"]
            for name in (s["name"], *s["aliases"]):
                if ids.setdefault(_norm(name), s["id"]) != s["id"]:
                    raise SystemExit(f"{path.name}: {name!r} belongs to two suppliers")
        return cls(names, ids)

    @classmethod
    def from_env(cls) -> Suppliers:
        return cls.load(Path(os.getenv("HIVE_SUPPLIERS") or DEFAULT_FILE))

    def match(self, name: str) -> str | None:
        return self.ids.get(_norm(name))

    def key(self, name: str) -> str:
        """The id, or for an unknown name a key of its own. It is made from a hash, so text from outside
        never becomes a key."""
        digest = hashlib.sha256(_norm(name).encode()).hexdigest()[:12]
        return self.match(name) or f"unmatched-{digest}"

    def find(self, asked: str) -> str | None:
        """The id for an id, a name or an alias from the list, or None."""
        return asked if asked in self.names else self.match(asked)

    def lookup(self, asked: str) -> str:
        """For a question: an id, a name, an alias or the key of an unmatched supplier."""
        return self.find(asked) or asked
