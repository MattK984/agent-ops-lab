"""Demo or real use. Both programs get the mode from outside and stop without one, so neither can take the
wrong clock, call a model by accident or name the wrong command in a message."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Mode:
    name: str
    start: str  # the command that reads documents and starts the page
    review: str  # the command that only starts the page
    expired: str  # what to do if no open proposal can be approved any more
    real: bool = False  # real time, the real model, a named reviewer


DEMO = Mode(
    "demo",
    start="./intake.sh demo",
    review="./intake.sh review",
    expired="./intake.sh reset deletes the data of the demo, then ./intake.sh demo starts again.",
)
REAL = Mode(
    "real",
    start="./intake.sh run",
    review="./intake.sh review --real",
    expired="You can still reject them or take them over. A document with a changed text counts as a new one.",
    real=True,
)
MODES = {m.name: m for m in (DEMO, REAL)}
