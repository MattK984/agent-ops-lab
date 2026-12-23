"""Settings of the triage job and the eval, from the environment."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

DEFAULT_INVENTORY = "/app/inventory/plant-estate.yaml"


@dataclass(frozen=True)
class Settings:
    model_on: bool = True
    model: str | None = None
    price_in: float | None = None
    price_out: float | None = None
    inventory: Path = Path(DEFAULT_INVENTORY)


def _number(env: Mapping[str, str], name: str) -> float | None:
    value = (env.get(name) or "").strip()
    try:
        return float(value) if value else None
    except ValueError:
        raise SystemExit(f"{name} must be a number, not {value!r}") from None


def settings_from_env(env: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if env is None else env
    switch = (env.get("DOCS_LLM") or "on").strip().lower()
    if switch not in ("on", "off"):
        raise SystemExit(f"DOCS_LLM must be on or off, not {switch!r}")
    return Settings(
        model_on=switch == "on",
        model=(env.get("DOCS_LLM_MODEL") or "").strip() or None,
        price_in=_number(env, "TRIAGE_PRICE_IN_PER_MTOK"),
        price_out=_number(env, "TRIAGE_PRICE_OUT_PER_MTOK"),
        inventory=Path((env.get("CVE_INVENTORY") or "").strip() or DEFAULT_INVENTORY),
    )
