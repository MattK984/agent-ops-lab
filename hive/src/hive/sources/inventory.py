"""Inventory file: the properties of every asset. The file has no date, so a content is known since the
first sync that saw it."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from hive.facts import ASSET, CODE, HAS_PROPERTIES, INVENTORY, Entity, Fact

FIELDS = (
    "role",
    "zone",
    "security_zone",
    "purdue_level",
    "criticality",
    "owner",
    "safety_impact",
    "compensating_controls",
    "patch_window",
    "vendor_approval",
)
_CPE_SPLIT = re.compile(r"(?<!\\):")


def _plain(cpe_value: str) -> str:
    """A CPE field as text: no escape characters, underscores as spaces (as in doc_triage/inventory.py)."""
    return re.sub(r"\\(.)", r"\1", cpe_value).replace("_", " ")


def _installed(software: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Products with a version. Hardware entries have none."""
    out = []
    for entry in software:
        fields = _CPE_SPLIT.split(entry["cpe"])
        if fields[2] != "h":
            version = " ".join(_plain(v) for v in fields[5:7] if v not in ("*", "-"))
            out.append({"product": _plain(fields[4]), "version": version})
    return out


def read(path: Path) -> list[dict[str, Any]]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))["hosts"]


def facts(hosts: list[dict[str, Any]], now: datetime) -> list[Fact]:
    return [
        Fact(
            Entity(ASSET, h["id"]),
            HAS_PROPERTIES,
            None,
            CODE,
            now,
            INVENTORY,
            f"inventory#{h['id']}",
            {k: h.get(k) for k in FIELDS} | {"installed": _installed(h["software"])},
        )
        for h in hosts
    ]
