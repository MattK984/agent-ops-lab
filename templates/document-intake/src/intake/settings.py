"""Settings of the programs, from the environment that the Compose files set."""

from __future__ import annotations

import os
from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path

from intake import dates
from intake.mode import MODES, Mode
from intake.pack import Pack, load_pack
from intake.text import clean, shorten

DEFAULT_MODEL = "claude-haiku-5-5"
PRICES = ("INTAKE_PRICE_INPUT", "INTAKE_PRICE_OUTPUT")


def mode_from_env(env: Mapping[str, str] = os.environ) -> Mode:
    mode = MODES.get(env.get("INTAKE_MODE") or "")
    if mode is None:
        raise SystemExit("error: INTAKE_MODE must be demo or real, use ./intake.sh")
    return mode


def pack_from_env(env: Mapping[str, str] = os.environ) -> Pack:
    folder = env.get("INTAKE_PACK") or ""
    if not folder:
        raise SystemExit("error: INTAKE_PACK is not set (the folder of the pack)")
    return load_pack(Path(folder))


def clock_from_env(mode: Mode, env: Mapping[str, str] = os.environ) -> datetime | None:
    """The fixed time that the rules of the demo take as "now", as local time. None in real use: there the
    real time counts, and a fixed one is refused."""
    value = env.get("INTAKE_CLOCK") or ""
    if mode.real:
        if value:
            raise SystemExit("error: INTAKE_CLOCK is for the demo only")
        return None
    local = dates.parse_local(value)
    if local is None:
        raise SystemExit("error: INTAKE_CLOCK must look like 2027-01-31T08:00")
    return local.replace(tzinfo=dates.BERLIN)


def documents_from_env(
    mode: Mode, pack: Pack, env: Mapping[str, str] = os.environ
) -> Path:
    if not mode.real:
        return pack.folder / "documents"
    folder = env.get("INTAKE_INBOX") or ""
    if not folder:
        raise SystemExit("error: INTAKE_INBOX is not set (the folder of the documents)")
    return Path(folder)


def reviewer_from_env(mode: Mode, env: Mapping[str, str] = os.environ) -> str:
    name = shorten(clean(env.get("REVIEWER_NAME") or ""), 100)
    if name:
        return name
    if mode.real:
        raise SystemExit("error: REVIEWER_NAME is not set, real use needs a name")
    return "Demo reviewer"


def model_from_env(env: Mapping[str, str] = os.environ) -> str:
    """The name of the model. Without a key there is no model."""
    if not (env.get("ANTHROPIC_API_KEY") or "").strip():
        raise SystemExit("error: ANTHROPIC_API_KEY is not set")
    return (env.get("INTAKE_MODEL") or "").strip() or DEFAULT_MODEL


def tracing_from_env(mode: Mode, env: Mapping[str, str] = os.environ) -> bool:
    """A key alone never switches tracing on."""
    return mode.real and (env.get("LANGSMITH_TRACING") or "").lower() == "true"


def drop_empty(env: MutableMapping[str, str] = os.environ) -> None:
    """Compose passes a setting that is not set as an empty text. The libraries would take it for a value."""
    for name in list(env):
        if name.startswith(("ANTHROPIC_", "LANGSMITH_")) and not env[name].strip():
            del env[name]


@dataclass(frozen=True)
class Prices:
    """US dollars per million tokens, or why they are not known."""

    input: Decimal = Decimal(0)
    output: Decimal = Decimal(0)
    problem: str | None = None

    def cost(self, input_tokens: int, output_tokens: int) -> Decimal:
        return (input_tokens * self.input + output_tokens * self.output) / 1_000_000


def prices_from_env(env: Mapping[str, str] = os.environ) -> Prices:
    given = {name: (env.get(name) or "").strip() for name in PRICES}
    if missing := [name for name, value in given.items() if not value]:
        return Prices(problem=f"no price in .env ({' and '.join(missing)})")
    found = []
    for name, value in given.items():
        try:
            price = Decimal(value)
        except InvalidOperation:
            price = Decimal("NaN")
        if not price.is_finite() or price <= 0:
            return Prices(problem=f"{name} in .env must be a number above 0")
        found.append(price)
    return Prices(found[0], found[1])
