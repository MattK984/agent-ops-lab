"""The history of one proposal: what came in, what was proposed and why, and who decided.

    python -m intake.audit <proposal id>        # or: ./intake.sh audit <proposal id> [--real]

Runs with the role of the worker and only reads. It also prints an answer that the guard rejected, marked as
such; the page never shows it."""

from __future__ import annotations

import json
import re
import sys
from typing import Any

import psycopg

from intake import guard, settings
from intake.answer import HAND_WRITTEN, source_text
from intake.dates import show, show_real
from intake.decide import LARGEST_ID
from intake.mode import Mode
from intake.store import History, passages
from intake.text import clean, visible


def _block(text: str) -> list[str]:
    return [f"  | {line}".rstrip() for line in visible(text).splitlines()]


def _hits(hits: list[dict[str, Any]]) -> list[str]:
    return [f"  {h['rule']}: {clean(h['text'])}" for h in hits] or ["  none"]


def _facts(facts: dict[str, Any]) -> list[str]:
    lines = [f"  document type: {facts['doc_type'] or 'not known'}"]
    if facts["summary"]:
        lines.append(f"  summary: {clean(facts['summary'])}")
    for name, f in facts["fields"].items():
        quotes = [
            f'{label}: "{clean(quote)}"' if label else f'"{clean(quote)}"'
            for label, quote in passages(f)
        ]
        lines.append(
            f"  {name}: {clean(f['value'])} <- {', '.join(quotes) or 'no quote'}"
        )
    for e in facts["entries"]:
        lines.append(f"  {'named' if e['counts'] else 'also named'}: {clean(e['id'])}")
    return lines


def _tokens(h: History) -> str:
    if h.proposal.source in (None, HAND_WRITTEN):
        return "  tokens: none, no model was called"
    if h.input_tokens is None or h.output_tokens is None:
        return "  tokens: not known"
    return f"  tokens: {h.input_tokens} in, {h.output_tokens} out"


def render(h: History, mode: Mode) -> str:
    p = h.proposal
    rejected = p.guard_result == guard.REJECTED
    lines = [
        f"Proposal {p.id}",
        "",
        "Document",
        f"  name: {clean(p.document_name)}",
        f"  SHA-256: {p.document_sha256}",
        f"  read: {show_real(p.created_at)}",
        *_block(p.document_text),
        "",
        "Answer"
        + (" (rejected by the guard, not shown on the page)" if rejected else ""),
        f"  source: {source_text(p.source, p.guard_result != guard.NO_ANSWER, stored=not mode.real)}",
        _tokens(h),
    ]
    if h.prompt_version:
        lines.append(f"  prompt version: {h.prompt_version}")
    if h.trace_id:
        lines.append(f"  trace in LangSmith: {h.trace_id}")
    if note := p.facts.get("note"):
        lines.append(f"  note: {clean(note)}")
    if h.answer is not None:
        lines += _block(json.dumps(h.answer, ensure_ascii=False, indent=2))
    lines += [
        "",
        "Guard",
        f"  {p.guard_result}",
        *[f"  - {r}" for r in h.guard_reasons],
    ]
    lines += ["", "Facts", *_facts(p.facts)]
    lines += ["", "Clock of the rules", f"  {show(p.clock)} (Europe/Berlin)"]
    lines += ["", "Rules", *_hits(p.facts["hits"])]
    lines += ["", "Open points", *_hits(p.facts["open_points"])]
    lines += [
        "",
        "Proposal",
        f"  next step: {p.next_step}",
        f"  hash: {p.hash} ({'matches the stored content' if p.intact else 'DOES NOT MATCH'})",
        "",
        "Draft",
        *(_block(p.draft) if p.draft is not None else ["  none"]),
        "",
        "Decision",
    ]
    if d := p.decision:
        lines.append(
            f"  {d.verdict} by {clean(d.decided_by)}, {show_real(d.decided_at)}"
        )
        lines += [f"  reason: {clean(d.reason)}"] if d.reason else []
        lines.append(f"  hash: {d.proposal_hash}")
    else:
        lines.append("  none")
    lines += ["", "Release"]
    lines.append(
        f"  released {show_real(p.released_at)}" if p.released_at else "  none"
    )
    lines += ["", "Refused decisions"]
    lines += [
        f"  {show_real(e.created_at)} {clean(e.verdict)} by {clean(e.decided_by)}: {clean(e.problem)}"
        for e in h.refused_decisions
    ] or ["  none"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    from intake import db

    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or not re.fullmatch(r"[0-9]{1,30}", args[0]):
        raise SystemExit("error: give the number of one proposal")
    number = int(args[0])
    mode = settings.mode_from_env()
    store = db.PostgresWorkerStore(db.start(db.WORKER, mode))
    try:
        found = store.history(number) if number <= LARGEST_ID else None
    except psycopg.OperationalError:
        raise SystemExit("error: the connection to the database was lost") from None
    if found is None:
        raise SystemExit(f"error: there is no proposal {number}")
    print(render(found, mode))


if __name__ == "__main__":
    main()
