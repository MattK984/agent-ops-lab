"""The plant's assets (agents/cve_triage/inventory/plant-estate.yaml) and which of them a document names."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from doc_triage.text import collapse

_CPE_SPLIT = re.compile(r"(?<!\\):")


def _plain(cpe_value: str) -> str:
    """A CPE field as text: no escape characters, underscores as spaces."""
    return re.sub(r"\\(.)", r"\1", cpe_value).replace("_", " ")


@dataclass(frozen=True)
class Software:
    part: str  # a application | o operating system, firmware | h hardware
    product: str
    version: str  # with the update, e.g. "7.5 sp2"
    keywords: tuple[str, ...]

    @property
    def terms(self) -> tuple[str, ...]:
        return self.keywords + ((self.product,) if self.part == "a" else ())

    @property
    def installed(self) -> str:
        return f"{self.product} {self.version}".strip()


@dataclass(frozen=True)
class Asset:
    id: str
    role: str
    zone: str
    owner: str
    patch_window: str
    vendor_approval: bool
    software: tuple[Software, ...]


@dataclass(frozen=True)
class Inventory:
    organisation: str
    assets: tuple[Asset, ...]


@dataclass(frozen=True)
class Match:
    asset: Asset
    installed: tuple[str, ...]  # software to show next to the affected versions


def _software(entry: dict[str, Any]) -> Software:
    fields = _CPE_SPLIT.split(entry["cpe"])
    version = [_plain(v) for v in fields[5:7] if v not in ("*", "-")]
    return Software(
        part=fields[2],
        product=_plain(fields[4]),
        version=" ".join(version),
        keywords=tuple(entry.get("keywords") or ()),
    )


def _zone(host: dict[str, Any]) -> str:
    zone, name = host.get("zone") or "unknown", host.get("security_zone")
    return f"{name} ({zone})" if name else str(zone)


def load_inventory(path: Path) -> Inventory:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return Inventory(
        organisation=data["organisation"],
        assets=tuple(
            Asset(
                id=h["id"],
                role=h["role"],
                zone=_zone(h),
                owner=h["owner"],
                patch_window=h["patch_window"],
                vendor_approval=bool(h.get("vendor_approval")),
                software=tuple(_software(s) for s in h["software"]),
            )
            for h in data["hosts"]
        ),
    )


def names(term: str, document: str) -> bool:
    """The term is in the document as a whole word; case and kind of whitespace don't matter."""
    pattern = rf"(?<!\w){re.escape(collapse(term).casefold())}(?!\w)"
    return re.search(pattern, collapse(document).casefold()) is not None


def match_assets(inventory: Inventory, document: str) -> list[Match]:
    """An asset matches by its id, a keyword of its software or the product name of an application.

    Installed software: the entries that matched; if only the id did, all entries except hardware."""
    out = []
    for asset in inventory.assets:
        hits = [s for s in asset.software if any(names(t, document) for t in s.terms)]
        if hits or names(asset.id, document):
            shown = hits or [s for s in asset.software if s.part != "h"]
            out.append(Match(asset, tuple(s.installed for s in shown)))
    return out
