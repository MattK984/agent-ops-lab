"""The draft: the fixed text of the pack for this step, filled with checked facts.

Every value is put in once, in one pass, as one line without control characters. So a value can neither add
lines to a draft nor smuggle in another placeholder."""

from __future__ import annotations

from string import Template

from intake.pack import BY_HAND, Case, Pack, Result
from intake.text import clean


def render(pack: Pack, case: Case, result: Result) -> str | None:
    """None for `by_hand`: there is nothing to release."""
    if result.step == BY_HAND:
        return None
    values = {
        name: clean(v) if isinstance(v, str) else "\n".join(clean(line) for line in v)
        for name, v in pack.draft_values(case, result).items()
    }
    return Template(pack.templates[result.step]).substitute(values)
