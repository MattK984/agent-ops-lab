"""Decisions (PROJ-8, PROJ-9): accept or revoke the risk of an open pair, or approve a model analysis.

A decision is a finding event with event = 'decision' in cve.finding_events (migration 006),
written by a person, never by a run. It never changes whether a pair is open or retired.
An approval (reason analysis_approved, migration 007) marks one model analysis as checked by a
person: its trust tier becomes `approved`, so recall may use it. It is not a risk decision.

    python -m cve_triage.decide accept --cve CVE-… --host HOST --by "NAME" --until YYYY-MM-DD \\
        --risk "TEXT" --option "TEXT" [--option "TEXT" …] [--note "TEXT"] [--synthetic] [--dry-run]
    python -m cve_triage.decide revoke --cve CVE-… --host HOST --by "NAME" --note "TEXT" \\
        [--synthetic] [--dry-run]
    python -m cve_triage.decide approve --analysis ID --by "NAME" [--note "TEXT"] [--synthetic] [--dry-run]

Every limit and date rule is checked before anything is written; a refusal exits 2. The decision
stores its basis (the pair's latest analysis, CVSS, KEV and the host hash) so the explain tool can
tell later whether the facts got worse. `--by` is free text: there is no login.
See docs/cve-triage/decisions.md and docs/cve-triage/trust.md.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC, date, datetime, timedelta
from typing import Any

from cve_triage.assess import host_facts, host_hash
from cve_triage.db import Store
from cve_triage.matcher import Inventory
from cve_triage.trust import APPROVAL, APPROVED, SOURCE

ACCEPTED, REVOKED = "risk_accepted", "acceptance_revoked"
MAX_DAYS = 365
BY_MAX, RISK_MAX, OPTION_MAX, NOTE_MAX = 80, 500, 200, 500
OPTIONS_MAX = 5


class Refused(Exception):
    """A decide command that must not write anything (exit 2)."""


def today_utc() -> date:
    return datetime.now(UTC).date()


def check_text(name: str, value: str | None, max_len: int, required: bool) -> None:
    if value is None or not value.strip():
        if required:
            raise Refused(f"{name} is required (1-{max_len} characters)")
        return
    if len(value) > max_len:
        raise Refused(f"{name} is {len(value)} characters; the limit is {max_len}")


def check_limits(args: argparse.Namespace) -> None:
    check_text("--by", args.by, BY_MAX, required=True)
    if args.action == "accept":
        check_text("--risk", args.risk, RISK_MAX, required=True)
        options = args.option or []
        if not 1 <= len(options) <= OPTIONS_MAX:
            raise Refused(
                f"give 1 to {OPTIONS_MAX} --option values (got {len(options)})"
            )
        for opt in options:
            check_text("--option", opt, OPTION_MAX, required=True)
    check_text("--note", args.note, NOTE_MAX, required=args.action == "revoke")
    if args.action == "approve" and args.analysis < 1:
        raise Refused(f"--analysis {args.analysis} is not an analysis id")


def parse_until(text: str) -> date:
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise Refused(f"--until {text!r} is not a date (YYYY-MM-DD)") from None


def check_until(until: date, today: date, synthetic: bool) -> str | None:
    """Refuse an end date that is not after today (unless synthetic) or more than 365 days ahead.
    Returns a warning for a synthetic acceptance that is already expired (or ends today)."""
    if until > today + timedelta(days=MAX_DAYS):
        raise Refused(
            f"--until {until} is more than {MAX_DAYS} days ahead (latest {today + timedelta(days=MAX_DAYS)})"
        )
    if until <= today:
        if not synthetic:
            raise Refused(
                f"--until {until} is not after today ({today}); an acceptance needs a future end date"
            )
        return f"warning: --until {until} is not after today ({today}); recording a synthetic acceptance that is already expired"
    return None


def basis(
    state: dict[str, Any] | None, inventory: Inventory, host_id: str
) -> dict[str, Any]:
    """The facts of the pair now: latest analysis, CVSS, KEV, host hash (None if the host is gone)."""
    host = next((h for h in inventory.hosts if h.id == host_id), None)
    state = state or {}
    return {
        "analysis_id": state.get("analysis_id"),
        "final_priority": state.get("final_priority"),
        "cvss": state.get("cvss"),
        "kev": bool(state.get("kev")),
        "host_hash": host_hash(host_facts(host.meta)) if host else None,
    }


def approval_row(args: argparse.Namespace, store: Store) -> dict[str, Any]:
    """Check the analysis and build the approval row. Reads only. The pair need not be open."""
    rec = store.analysis_record(args.analysis)
    if rec is None:
        raise Refused(f"analysis #{args.analysis} does not exist")
    if rec["tier"] == SOURCE:
        raise Refused(
            f"analysis #{args.analysis} is a rule-only row (tier source): there is no model answer to approve"
        )
    if rec["guard_result"] == "rejected":
        raise Refused(
            f"analysis #{args.analysis} was rejected by the guard and cannot be approved"
        )
    if rec["tier"] == APPROVED:
        raise Refused(
            f"analysis #{args.analysis} is already approved "
            f"(cve.finding_events#{rec['approval_event_id']})"
        )
    return {
        "cve_id": rec["cve_id"],
        "host_id": rec["host_id"],
        "event": "decision",
        "reason": APPROVAL,
        "actor": args.by,
        "valid_until": None,
        "rationale": {
            "analysis_id": rec["id"],
            "note": args.note,
            "synthetic": bool(args.synthetic),
            "basis": {
                "final_priority": rec["final_priority"],
                "rule_priority": rec["rule_priority"],
                "guard_result": rec["guard_result"],
                "needs_review": bool(rec["needs_review"]),
            },
        },
    }


def build_row(
    args: argparse.Namespace,
    store: Store,
    inventory: Inventory | None,
    until: date | None,
) -> dict[str, Any]:
    """Check the pair (or, for approve, the analysis) and build the decision row. Reads only."""
    if args.action == "approve":
        return approval_row(args, store)
    assert inventory is not None  # accept and revoke load it
    pair = f"{args.cve} on {args.host}"
    state = store.pair_state(args.cve, args.host)
    if args.action == "accept":
        if state is None:
            raise Refused(f"{pair} is not a known pair")
        if state["status"] != "open":
            raise Refused(f"{pair} is not open (retired: {state['retire_reason']})")
        if not any(h.id == args.host for h in inventory.hosts):
            raise Refused(f"host {args.host} is not in the inventory")
        reason = ACCEPTED
        options, risk = list(args.option), args.risk
    else:
        current = store.current_decision(args.cve, args.host)
        if current is None or current["reason"] != ACCEPTED:
            raise Refused(f"{pair} has no current acceptance to revoke")
        reason = REVOKED
        options, risk = [], None
    return {
        "cve_id": args.cve,
        "host_id": args.host,
        "event": "decision",
        "reason": reason,
        "actor": args.by,
        "valid_until": until,
        "rationale": {
            "options": options,
            "risk": risk,
            "note": args.note,
            "synthetic": bool(args.synthetic),
            "basis": basis(state, inventory, args.host),
        },
    }


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="python -m cve_triage.decide",
        description="Record or revoke a risk acceptance for an open (CVE, host) pair, "
        "or approve a model analysis.",
    )
    sub = ap.add_subparsers(dest="action", required=True)
    acc = sub.add_parser("accept", help="accept the risk of an open pair until a date")
    rev = sub.add_parser("revoke", help="revoke the current acceptance of a pair")
    apr = sub.add_parser(
        "approve", help="approve a model analysis (trust tier approved, PROJ-9)"
    )
    for p in (acc, rev):
        p.add_argument("--cve", required=True, help="CVE id, e.g. CVE-2026-1001")
        p.add_argument("--host", required=True, help="host id from the inventory")
    apr.add_argument(
        "--analysis", required=True, type=int, help="id of the analysis (cve.analyses)"
    )
    apr.add_argument("--note", help="optional note (0-500)")
    for p in (acc, rev, apr):
        p.add_argument("--by", required=True, help="who decides (free text, 1-80)")
        p.add_argument(
            "--synthetic", action="store_true", help="synthetic demo decision"
        )
        p.add_argument(
            "--dry-run", action="store_true", help="print the row, write nothing"
        )
    acc.add_argument(
        "--until", required=True, help="end date YYYY-MM-DD, at most 365 days ahead"
    )
    acc.add_argument("--risk", required=True, help="the risk accepted (1-500)")
    acc.add_argument(
        "--option", action="append", help="an option considered (1-200, 1 to 5 times)"
    )
    acc.add_argument("--note", help="optional note (0-500)")
    rev.add_argument(
        "--note", required=True, help="why the acceptance is revoked (1-500)"
    )
    return ap


def main(
    argv: list[str] | None = None,
    store: Store | None = None,
    inventory: Inventory | None = None,
) -> int:
    args = parser().parse_args(argv)
    try:
        check_limits(args)
        until = None
        if args.action == "accept":
            until = parse_until(args.until)
            warning = check_until(until, today_utc(), args.synthetic)
            if warning:
                print(warning, file=sys.stderr)
    except Refused as e:
        print(f"refusing: {e}", file=sys.stderr)
        return 2
    close = None
    if store is None:  # same checks as the triage job, before anything else
        from cve_triage.db import open_agent_store

        pg = open_agent_store()
        store, close = pg, pg.close
    try:
        if inventory is None and args.action != "approve":
            from cve_triage.triage import DEFAULT_INVENTORY

            inventory = Inventory.load(os.getenv("CVE_INVENTORY") or DEFAULT_INVENTORY)
        try:
            row = build_row(args, store, inventory, until)
        except Refused as e:
            print(f"refusing: {e}", file=sys.stderr)
            return 2
        if args.dry_run:
            print(json.dumps({**row, "dry_run": True}, indent=2, default=str))
            return 0
        print(store.save_decision(row))
        return 0
    finally:
        if close is not None:
            close()


if __name__ == "__main__":
    sys.exit(main())
