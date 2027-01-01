"""Were old risk decisions changed? The check of the decision ledger (PROJ-28, PROJ-29).

    docker compose run --rm -T cve-triage python -m cve_triage.ledger verify [--json]
    ops/ledger-check.sh [--verify]    # on the host: runs `checkpoint` below for every estate

The database writes one record per risk decision, and per state event of such a finding, into
cve.decision_ledger (migration 010). Each record holds a hash of its content and of the record before it.
This command reads ledger, events and triggers in one read-only snapshot, computes every hash again without
the SQL function, and names what was changed, removed, added or moved. It repairs nothing.

`checkpoint` does the same check and compares the ledger with the signed ledger checkpoints, `NUMBER HASH` lines on
stdin whose signatures the host has checked. All its messages go to stderr. stdout has the number and hash of the
last record, for the host to sign, and only if the ledger is intact and that record is new.

Exit 0: intact. Exit 1: broken, one line per problem. Exit 2: could not check, one line.
The output has only numbers, ids and hashes: no name and no free text of a decision.
See docs/cve-triage/ledger.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections.abc import Collection, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from cve_triage.db import (
    require_agent_credentials,
    require_least_privilege,
    trigger_problem,
)

MIGRATION = "db/migrations/010_decision_ledger.sql"
FORMAT = "ledger-v1"
NO_HASH = "0" * 64  # the hash before the first record
CONNECT_TIMEOUT_S = 10
LIMITS = (
    "This shows that nothing was changed since it was recorded, not that a decision was right. "
    "It does not know the signed checkpoints: ops/ledger-check.sh --verify compares the ledger with them."
)
# NUMBER HASH as this command prints it: no zeros in front, small hex digits, a number that fits into a bigint
CHECKPOINT = re.compile(r"([1-9][0-9]{0,18}) ([0-9a-f]{64})")

# (table, trigger) -> (function in schema cve, pg_trigger.tgtype). tgtype adds up: 1 per row, 2 before,
# 4 INSERT, 8 DELETE, 16 UPDATE, 32 TRUNCATE. A trigger of the same name that does less is not the trigger.
APPEND_ONLY, NO_TRUNCATE, AFTER_INSERT = 1 + 2 + 8 + 16, 2 + 32, 4
TRIGGERS = {
    ("finding_events", "finding_events_ledger"): ("ledger_after_event", AFTER_INSERT),
    ("finding_events", "finding_events_append_only"): ("block_mutation", APPEND_ONLY),
    ("finding_events", "finding_events_no_truncate"): ("block_mutation", NO_TRUNCATE),
    ("decision_ledger", "decision_ledger_append_only"): ("block_mutation", APPEND_ONLY),
    ("decision_ledger", "decision_ledger_no_truncate"): ("block_mutation", NO_TRUNCATE),
}

APPLIED_SQL = """
SELECT current_database()::text,
       coalesce(has_table_privilege(to_regclass('cve.decision_ledger'), 'SELECT'), false)
   AND coalesce(has_table_privilege(to_regclass('cve.ledger_source'), 'SELECT'), false)
"""
RECORDS_SQL = """
SELECT seq, event_id, content, recorded_at, prev_hash, hash FROM cve.decision_ledger ORDER BY seq
"""
SOURCE_SQL = "SELECT event_id, content FROM cve.ledger_source"
EXISTING_SQL = """
SELECT id FROM cve.finding_events WHERE id IN (SELECT event_id FROM cve.decision_ledger)
"""
# on for normal sessions ('O' or 'A'), without a condition and not only for some columns
TRIGGERS_SQL = """
SELECT c.relname::text, t.tgname::text, p.proname::text, t.tgtype::int
  FROM pg_trigger t
  JOIN pg_class c ON c.oid = t.tgrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_proc p ON p.oid = t.tgfoid
  JOIN pg_namespace pn ON pn.oid = p.pronamespace
 WHERE n.nspname = 'cve' AND pn.nspname = 'cve' AND NOT t.tgisinternal
   AND t.tgenabled IN ('O', 'A') AND t.tgqual IS NULL AND cardinality(t.tgattr::int2[]) = 0
"""


class CannotCheck(Exception):
    """The ledger could not be checked (exit 2). Carries the one line."""


@dataclass(frozen=True)
class Record:
    seq: int
    event_id: int
    content: str
    recorded_at: str
    prev_hash: str
    hash: str


@dataclass(frozen=True)
class Snapshot:
    """What the check needs, read at one moment."""

    records: list[Record]
    # event id -> content, for every event that belongs in the ledger now (cve.ledger_source)
    source: Mapping[int, str]
    # ids of the recorded events that exist in cve.finding_events, in the ledger's source or not
    existing: Collection[int]
    triggers_off: list[tuple[str, str]] = field(default_factory=list)


# ---------------------------------------------------------------- the check


def record_hash(r: Record) -> str:
    """SHA-256 over six parts joined with a line feed. The content is last, so line feeds in it are
    harmless."""
    parts = (FORMAT, str(r.seq), str(r.event_id), r.recorded_at, r.prev_hash, r.content)
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


def chain_problems(records: Iterable[Record]) -> list[str]:
    """Numbers, hash before and own hash of every record, in the order of their numbers."""
    problems = []
    expected, before = 1, NO_HASH
    for r in records:
        if r.seq > expected:
            # the record it names is gone, so its hash before can't be compared
            last = r.seq - 1
            problems.append(
                f"record #{expected} missing"
                if last == expected
                else f"records #{expected} to #{last} missing"
            )
        elif r.seq < expected or r.prev_hash != before:
            problems.append(f"record #{r.seq} does not follow the record before it")
        if record_hash(r) != r.hash:
            problems.append(f"record #{r.seq} was changed")
        expected, before = r.seq + 1, r.hash
    return problems


def checkpoint_problems(
    records: Iterable[Record], checkpoints: Mapping[int, str]
) -> list[str]:
    """Signed ledger checkpoints (number -> hash) that the ledger does not contain any more."""
    hashes = {r.seq: r.hash for r in records}
    problems = []
    for seq, signed in sorted(checkpoints.items()):
        if seq not in hashes:
            problems.append(f"record #{seq} of a signed checkpoint is gone")
        elif hashes[seq] != signed:
            problems.append(f"record #{seq} is not the one of its signed checkpoint")
    return problems


def check(s: Snapshot, checkpoints: Mapping[int, str] | None = None) -> list[str]:
    """Every problem, one line each: the chain, the recorded events, events without a record, triggers, signed
    ledger checkpoints.
    A state event outside the ledger's source is no fault if its pair has no risk decision any more: then
    the decision is the problem that is named. Every other recorded event has to be in the source."""
    problems = chain_problems(s.records) + [text for _, text in event_problems(s)]
    problems += [trigger_problem(*t) for t in s.triggers_off]
    return problems + checkpoint_problems(s.records, checkpoints or {})


def event_problems(s: Snapshot) -> list[tuple[int, str]]:
    """Records and events compared in both directions: event id and problem. The evidence pack asks this for
    one finding."""
    problems = []
    decided = {finding(c) for c in s.source.values()}  # pairs with a risk decision now
    for r in s.records:
        gone = f"event #{r.event_id} of record #{r.seq} is gone"
        differs = f"event #{r.event_id} is not what record #{r.seq} says"
        if r.event_id not in s.existing:
            problems.append((r.event_id, gone))
        elif r.event_id not in s.source:
            if not is_state_event(r.content) or finding(r.content) in decided:
                problems.append((r.event_id, differs))
        elif s.source[r.event_id] != r.content:
            problems.append((r.event_id, differs))
    recorded = {r.event_id for r in s.records}
    return problems + [
        (i, f"event #{i} has no record") for i in sorted(set(s.source) - recorded)
    ]


# ---------------------------------------------------------------- the answer


def count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def broken_line(problems: list[str]) -> str:
    """ops/ledger-check.sh takes exit 1 for a broken ledger only with this line."""
    return f"Ledger broken: {count(len(problems), 'problem')}"


def finding(content: str) -> Any:
    """The (CVE, host) pair a record is about."""
    try:
        event = json.loads(content)
        return str(event["cve_id"]), str(event["host_id"])
    except (ValueError, KeyError, TypeError):  # not written by the trigger
        return content


def is_state_event(content: str) -> bool:
    try:
        return json.loads(content)["event"] in ("retired", "reopened")
    except (ValueError, KeyError, TypeError):  # not written by the trigger
        return False


def report(s: Snapshot) -> dict[str, Any]:
    """The whole answer as data (the JSON output)."""
    problems = check(s)
    if problems:
        return {
            "status": "broken",
            "message": broken_line(problems),
            "problems": problems,
        }
    out: dict[str, Any] = {
        "status": "intact",
        "message": "Ledger intact: no records yet",
        "problems": [],
        "records": len(s.records),
        "findings": len({finding(r.content) for r in s.records}),
        "last_record": None,
    }
    if s.records:
        r = s.records[-1]
        day, short = r.recorded_at[:10], r.hash[:12]
        out["message"] = (
            f"Ledger intact: {count(out['records'], 'record')} for {count(out['findings'], 'finding')}, "
            f"last record #{r.seq} of {day}, hash {short}"
        )
        out["last_record"] = {"number": r.seq, "date": day, "hash": short}
        out["limits"] = LIMITS
    return out


def render(out: dict[str, Any]) -> str:
    lines = [*out["problems"], out["message"]]
    if "limits" in out:
        lines.append(out["limits"])
    return "\n".join(lines)


def report_checkpoint(
    s: Snapshot, checkpoints: Mapping[int, str]
) -> tuple[int, list[str], str | None]:
    """The answer of `checkpoint`: exit code, messages, and the line to sign if there is one."""
    problems = check(s, checkpoints)
    if problems:
        return 1, [*problems, broken_line(problems)], None
    if not s.records:
        return 0, ["Ledger intact: no records yet"], None
    newest = max(checkpoints, default=0)
    new = sum(r.seq > newest for r in s.records)
    message = (
        f"Ledger intact: {count(len(s.records), 'record')}, "
        f"{new} without a checkpoint before this run"
    )
    last = s.records[-1]
    return 0, [message], f"{last.seq} {last.hash}" if new else None


# ---------------------------------------------------------------- the database


def read(conn: Any) -> Snapshot:
    """Check the rights of the login, then read everything. `conn` is in one read-only transaction with
    one snapshot."""
    # a trigger of this check that is off is a problem of the ledger, not of the rights
    require_least_privilege(conn, tuple(trigger_problem(*t) for t in TRIGGERS))
    return read_ledger(conn)


def triggers_off(conn: Any) -> list[tuple[str, str]]:
    """The triggers of TRIGGERS that are missing, off, or do less than they should."""
    on = {(t, name): (f, kind) for t, name, f, kind in conn.execute(TRIGGERS_SQL)}
    return [t for t, want in TRIGGERS.items() if on.get(t) != want]


def read_ledger(conn: Any) -> Snapshot:
    """Read everything, whatever rights the login has (PROJ-31)."""
    database, applied = conn.execute(APPLIED_SQL).fetchone()
    if not applied:
        raise CannotCheck(f"refusing: apply {MIGRATION} to this database ({database})")
    return Snapshot(
        records=[Record(*row) for row in conn.execute(RECORDS_SQL)],
        source=dict(conn.execute(SOURCE_SQL).fetchall()),
        existing={row[0] for row in conn.execute(EXISTING_SQL)},
        triggers_off=triggers_off(conn),
    )


@contextmanager
def agent_connection() -> Iterator[Any]:
    """The agent's connection, in one read-only transaction with one snapshot. Whatever goes wrong is one
    line (CannotCheck)."""
    import psycopg

    try:
        require_agent_credentials()
        try:
            conn = psycopg.connect(
                os.getenv("DATABASE_URL", ""),
                autocommit=True,
                connect_timeout=CONNECT_TIMEOUT_S,
            )
        except psycopg.Error as exc:  # its text can hold parts of the login
            raise CannotCheck(
                f"refusing: the database could not be reached ({type(exc).__name__})"
            ) from None
        with conn:
            conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
            conn.read_only = True
            with conn.transaction():
                yield conn
    except psycopg.Error as exc:
        why = exc.diag.message_primary or type(exc).__name__
        raise CannotCheck(
            f"refusing: the database could not be read ({' '.join(why.split())})"
        ) from None
    except SystemExit as exc:  # the rights check
        raise CannotCheck(str(exc)) from None


def snapshot() -> Snapshot:
    """Connect as the agent, check its rights and read."""
    with agent_connection() as conn:
        return read(conn)


# ---------------------------------------------------------------- the command


def read_checkpoints(text: str) -> dict[int, str]:
    """`NUMBER HASH` lines, or none. A line in another format is not repeated: it can hold anything."""
    checkpoints: dict[int, str] = {}
    for n, line in enumerate(text.removesuffix("\n").split("\n") if text else [], 1):
        m = CHECKPOINT.fullmatch(line)
        if not m or int(m[1]) in checkpoints:
            raise CannotCheck(
                f"refusing: line {n} of the input is not a new NUMBER HASH"
            )
        checkpoints[int(m[1])] = m[2]
    return checkpoints


def checkpoint() -> int:
    try:
        try:
            text = sys.stdin.read()
        except UnicodeDecodeError:
            raise CannotCheck("refusing: the input is not text") from None
        checkpoints = read_checkpoints(text)
        code, messages, to_sign = report_checkpoint(snapshot(), checkpoints)
    except CannotCheck as exc:
        print(exc, file=sys.stderr)
        return 2
    print("\n".join(messages), file=sys.stderr)
    if to_sign:
        print(to_sign)
    return code


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m cve_triage.ledger",
        description="Check the ledger of the risk decisions. Read-only.",
    )
    sub = ap.add_subparsers(dest="action", required=True)
    verify = sub.add_parser("verify", help="check every record, event and trigger")
    verify.add_argument("--json", action="store_true", help="JSON instead of text")
    sub.add_parser(
        "checkpoint",
        help="the same check against signed checkpoints on stdin; prints the line to sign",
    )
    args = ap.parse_args(argv)
    if args.action == "checkpoint":
        return checkpoint()
    try:
        out = report(snapshot())
    except CannotCheck as exc:
        if args.json:
            print(json.dumps({"status": "not checked", "message": str(exc)}, indent=2))
        else:
            print(exc, file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2) if args.json else render(out))
    return 1 if out["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
