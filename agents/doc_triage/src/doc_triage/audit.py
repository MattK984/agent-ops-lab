"""The history of one proposal: who approved what, when, and on which basis.

    python -m doc_triage.audit <proposal id>

Read-only, with the docs_agent role. A rejected model answer is not shown; it stays in
docs.proposals.answer."""

from __future__ import annotations

import argparse
from datetime import datetime
from typing import Any

from doc_triage import briefing, guard
from doc_triage.dates import BERLIN
from doc_triage.store import REJECT_REASON, TAP_REFUSED, proposal_hash
from doc_triage.text import clean


def _rows(conn: Any, sql: str, proposal_id: int) -> list[dict[str, Any]]:
    cur = conn.execute(sql, (proposal_id,))
    names = [c.name for c in cur.description]
    return [dict(zip(names, row)) for row in cur.fetchall()]


def history(conn: Any, proposal_id: int) -> dict[str, Any] | None:
    found = _rows(
        conn,
        """SELECT p.*, d.file_name, d.body, d.read_at, d.run_id
             FROM docs.proposals p JOIN docs.documents d ON d.sha256 = p.document_sha256
            WHERE p.id = %s""",
        proposal_id,
    )
    if not found:
        return None
    return {
        "proposal": found[0],
        **{
            table: _rows(
                conn,
                f"SELECT * FROM docs.{table} WHERE proposal_id = %s ORDER BY id",
                proposal_id,
            )
            for table in ("notifications", "decisions", "releases", "events")
        },
    }


def _at(value: datetime) -> str:
    return f"{value.astimezone(BERLIN):%Y-%m-%d %H:%M:%S} (Europe/Berlin)"


def _block(text: str) -> list[str]:
    return [
        f"  | {clean(line)}" if line.strip() else "  |" for line in text.splitlines()
    ]


def _facts(facts: dict[str, Any]) -> list[str]:
    lines = [f"  type: {facts['doc_type'] or 'not determined'}"]
    if facts["summary"]:
        lines.append(f"  summary: {clean(facts['summary'])}")
    for name, f in facts["fields"].items():
        lines.append(f'  {name}: {clean(f["value"])} <- "{clean(f["quote"] or "")}"')
    lines.append(f"  assets: {', '.join(a['id'] for a in facts['assets']) or 'none'}")
    lines.append(f"  CVE ids: {', '.join(facts['cves']) or 'none'}")
    for f in facts["findings"]:
        lines.append(
            f"  finding: {f['cve']} on {f['asset']}: {f['priority'] or ''} {f['state']}"
        )
    if not facts["findings_checked"]:
        lines.append("  findings not checked")
    return lines


def _memory(facts: dict[str, Any]) -> list[str]:
    """Proposals from before PROJ-19, and documents without a question, have no such key."""
    if "memory" not in facts:
        return ["  no question was asked for this proposal"]
    known = briefing.Known.from_json(facts["memory"])
    out = [f"  {text}" for text in briefing.head(known, facts["cves"])]
    out += [f"  - {line.show()}" for line in briefing.lines(known)]
    out.append(f"  step without the memory: {known.step_before}")
    for r in known.rules:
        out.append(
            f"  rule {r.rule} applied ({r.step}): {r.reason} [{', '.join(r.sources)}]"
        )
    return out if known.rules else [*out, "  no rule applied"]


def _event(e: dict[str, Any]) -> str:
    text = f"  {_at(e['created_at'])} {e['kind']}"
    d = e["detail"]
    if e["kind"] == TAP_REFUSED:
        text += f": {d['problem']} (tap {d['verdict']}, Telegram user {d['telegram_user_id']})"
    if e["kind"] == REJECT_REASON:
        text += f": {clean(d['text'])}"
    return text


def render(h: dict[str, Any]) -> str:
    p = h["proposal"]
    intact = p["hash"] == proposal_hash(
        p["document_sha256"], p["facts"], p["next_step"], p["draft"]
    )
    lines = [
        f"Proposal {p['id']}",
        "",
        "Document",
        f"  file: {clean(p['file_name'])}",
        f"  SHA-256: {p['document_sha256']}",
        f"  read: {_at(p['read_at'])}, run {p['run_id']}",
        *_block(p["body"]),
        "",
        "Model and guard",
        f"  model: {p['model']}, prompt {p['prompt_version']}",
        f"  tokens: {p['input_tokens']} in, {p['output_tokens']} out",
        f"  guard: {p['guard_result']}",
        *[f"  - {r}" for r in p["reasons"]],
    ]
    if p["guard_result"] == guard.REJECTED:
        lines.append(
            "  the rejected answer is not shown; it is in docs.proposals.answer"
        )
    lines += [
        "",
        "Facts",
        *_facts(p["facts"]),
        "",
        "Shared memory",
        *_memory(p["facts"]),
        "",
        "Proposal",
        f"  next step: {p['next_step']}",
        f"  rule: {p['rule']}",
        f"  hash: {p['hash']} ({'matches the stored content' if intact else 'DOES NOT MATCH'})",
        *_block(p["draft"]),
        "",
        "Message",
    ]
    for n in h["notifications"]:
        sent = (
            f", {_at(n['sent_at'])}, message {n['message_id']}" if n["sent_at"] else ""
        )
        lines.append(f"  {n['status']}, attempts {n['attempts']}{sent}")
    lines += ["", "Decision"]
    for d in h["decisions"]:
        lines.append(
            f"  {d['verdict']} by Telegram user {d['telegram_user_id']}, {_at(d['decided_at'])}, "
            f"message {d['message_id']}"
        )
        lines.append(f"  hash: {d['proposal_hash']}")
    lines += [] if h["decisions"] else ["  none"]
    lines += ["", "Release"]
    lines += [
        f"  released {_at(r['released_at'])}, hash {r['proposal_hash']}"
        for r in h["releases"]
    ]
    lines += [] if h["releases"] else ["  none"]
    lines += ["", "Events", *([_event(e) for e in h["events"]] or ["  none"])]
    lines += ["", f"Trace: {p['trace_id'] or 'none'}"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    from doc_triage.db import AGENT, connect

    parser = argparse.ArgumentParser(prog="python -m doc_triage.audit")
    parser.add_argument("proposal_id", type=int)
    args = parser.parse_args(argv)
    conn = connect(AGENT, read_only=True)
    try:
        found = history(conn, args.proposal_id)
    finally:
        conn.close()
    if found is None:
        raise SystemExit(f"no proposal {args.proposal_id}")
    print(render(found))


if __name__ == "__main__":
    main()
