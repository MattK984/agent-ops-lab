"""The baseline without a model: the type by a fixed word list, `ticket` or `no_action` by asset match,
every access request `ask`, the rest `manual`.

The words were written by a separate AI agent that saw neither the cases nor their labels, only a
description of the three types. They are fixed: do not tune them."""

from __future__ import annotations

from doc_triage import decide
from doc_triage.inventory import Inventory, match_assets, names
from doc_triage.model import ACCESS, ADVISORY, OTHER

ACCESS_WORDS = (
    "remote access",
    "remote maintenance",
    "remote support",
    "remote desktop",
    "fernwartung",
    "fernzugriff",
    "remote-zugriff",
    "vpn access",
    "teamviewer",
    "anydesk",
    "ssh access",
    "zugang zur maschine",
)
ADVISORY_WORDS = (
    "security advisory",
    "security notice",
    "vulnerability",
    "vulnerabilities",
    "cve",
    "security update",
    "patch",
    "sicherheitshinweis",
    "sicherheitslücke",
    "schwachstelle",
    "sicherheitsupdate",
)


def doc_type(text: str) -> str:
    if any(names(w, text) for w in ACCESS_WORDS):
        return ACCESS
    return ADVISORY if any(names(w, text) for w in ADVISORY_WORDS) else OTHER


def next_step(kind: str, text: str, inventory: Inventory) -> str:
    if kind == ACCESS:
        return decide.ASK
    if kind == ADVISORY:
        return decide.TICKET if match_assets(inventory, text) else decide.NO_ACTION
    return decide.MANUAL
