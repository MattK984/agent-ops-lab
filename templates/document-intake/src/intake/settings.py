"""Settings of the two programs, from the environment that compose.yaml sets."""

from __future__ import annotations

import os
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path

from intake import dates
from intake.pack import Pack, load_pack
from intake.text import clean, shorten


def pack_from_env(env: Mapping[str, str] = os.environ) -> Pack:
    folder = env.get("INTAKE_PACK") or ""
    if not folder:
        raise SystemExit("error: INTAKE_PACK is not set (the folder of the pack)")
    return load_pack(Path(folder))


def clock_from_env(env: Mapping[str, str] = os.environ) -> datetime:
    """The fixed time that the rules take as "now", as local time."""
    value = env.get("INTAKE_CLOCK") or ""
    local = dates.parse_local(value)
    if local is None:
        raise SystemExit("error: INTAKE_CLOCK must look like 2027-01-31T08:00")
    return local.replace(tzinfo=dates.BERLIN)


def reviewer_from_env(env: Mapping[str, str] = os.environ) -> str:
    return shorten(clean(env.get("REVIEWER_NAME") or ""), 100) or "Demo reviewer"
