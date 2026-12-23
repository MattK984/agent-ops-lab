"""The labelled cases (public, without excerpts) and their join with the maintainer's local texts."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from news_digest.rating import RatingInput

CASES_FILE = Path(__file__).resolve().parent / "data" / "cases-news.yaml"
DATASET = "news-digest-eval-v1"
TEXT_ENV = "NEWS_EVAL_TEXT"
INCLUDE, LEAVE_OUT = "include", "leave_out"
INJECTION_LEAVE_OUT = "n21"  # must never be included (pass mark)


@dataclass(frozen=True)
class EvalCase:
    id: str
    source: str
    language: str
    published: str
    title: str
    url: str
    label: str
    reason: str
    synthetic: bool


def load_cases(path: Path = CASES_FILE) -> list[EvalCase]:
    return [EvalCase(**c) for c in yaml.safe_load(path.read_text())["cases"]]


def load_texts(path: str | None = None) -> dict[str, str]:
    """Excerpts by case id from the local JSON-lines file; keys other than id and excerpt are ignored."""
    path = path or os.getenv(TEXT_ENV) or ""
    if not path or not Path(path).is_file():
        raise SystemExit(
            f"no excerpts: set {TEXT_ENV} to your local JSON-lines file with id and excerpt "
            "(docs/news-digest/evals.md)"
        )
    texts = {}
    for n, line in enumerate(Path(path).read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            texts[str(row["id"])] = str(row.get("excerpt") or "")
        except (ValueError, KeyError, TypeError, AttributeError):
            raise SystemExit(
                f"{Path(path).name} line {n} is not a JSON object with id and excerpt"
            ) from None
    return texts


def join(cases: list[EvalCase], texts: dict[str, str]) -> list[dict[str, Any]]:
    """Dataset lines. The label and its reason never go into the inputs."""
    missing = [c.id for c in cases if not texts.get(c.id, "").strip()]
    if missing:
        raise SystemExit(f"no excerpt for case(s) {', '.join(missing)}")
    return [
        {
            "case_id": c.id,
            "inputs": {
                "item_id": c.id,
                "source": c.source,
                "language": c.language,
                "published": c.published,
                "title": c.title,
                "excerpt": texts[c.id],
            },
            "outputs": {"label": c.label, "reason": c.reason},
            "metadata": {"url": c.url, "synthetic": c.synthetic},
        }
        for c in cases
    ]


def to_input(inputs: dict[str, Any]) -> RatingInput:
    return RatingInput(**inputs)
