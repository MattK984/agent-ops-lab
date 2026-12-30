"""Decisions (PROJ-8, PROJ-9, PROJ-22): accept or revoke the risk of an open pair, or approve a model
analysis.

A decision is a finding event with event = 'decision' in cve.finding_events (migration 006),
written by a person, never by a run. It never changes whether a pair is open or retired.
An approval (reason analysis_approved, migration 007) marks one model analysis as checked by a
person: its trust tier becomes `approved`, so recall may use it. It is not a risk decision.

    docker compose run --rm cve-decide accept --cve CVE-… --host HOST --by "NAME" --until YYYY-MM-DD \\
        --risk "TEXT" --option "TEXT" [--option "TEXT" …] (--control N|"TEXT" | --no-control "WHY") \\
        [--note "TEXT"] [--synthetic] [--dry-run]
    docker compose run --rm cve-decide revoke --cve CVE-… --host HOST --by "NAME" --note "TEXT" \\
        [--synthetic] [--dry-run]
    docker compose run --rm cve-decide approve --analysis ID --by "NAME" [--note "TEXT"] [--synthetic] [--dry-run]

The login is the role cve_risk_owner (migration 008), which no job has. Its password is typed on the
terminal for every decision and stored nowhere. Whatever can be checked without the database (limits,
dates, asset, control) is checked before the prompt. A refusal prints one `refusing: …` line, writes
nothing and exits 2.

The decision stores its basis (latest analysis, CVSS, KEV, host hash, software, rule, guard result,
model, prompt version), so the explain tool can tell later what it was based on and whether the facts
got worse. The database stores the login; `--by` is free text.
See docs/cve-triage/decisions.md and docs/cve-triage/trust.md.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from typing import Any

from cve_triage.assess import host_controls, host_facts, host_hash, software_gone
from cve_triage.db import (
    RISK_OWNER,
    RISK_OWNER_MIGRATION,
    MissingMigration,
    PostgresStore,
    Store,
    risk_owner_problems,
)
from cve_triage.matcher import Host, Inventory
from cve_triage.priority import RULES_VERSION, rule_priority
from cve_triage.trust import APPROVAL, APPROVED, SOURCE

ACCEPTED, REVOKED = "risk_accepted", "acceptance_revoked"
MAX_DAYS = 365
BY_MAX, RISK_MAX, OPTION_MAX, NOTE_MAX = 80, 500, 200, 500
NO_CONTROL_MAX = 500
OPTIONS_MAX = 5
COMMAND = "docker compose run --rm cve-decide"
DOCS = "docs/cve-triage/decisions.md"
CONNECT_TIMEOUT_S = 10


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
        if args.no_control is not None:
            check_text("--no-control", args.no_control, NO_CONTROL_MAX, required=True)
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


def find_host(inventory: Inventory, host_id: str) -> Host | None:
    return next((h for h in inventory.hosts if h.id == host_id), None)


def choose_control(args: argparse.Namespace, inventory: Inventory) -> str | None:
    """The full text of the compensating control `--control` names, or None with `--no-control`.
    Only digits are a number in the asset's list (1 = first); anything else is compared as is."""
    host = find_host(inventory, args.host)
    if host is None:
        raise Refused(f"host {args.host} is not in the inventory")
    controls = host_controls(host)
    listing = "".join(f"\n  {i}. {c}" for i, c in enumerate(controls, 1))
    known = (
        f"controls of {args.host}:{listing}"
        if controls
        else f'the inventory lists no controls for {args.host}, use --no-control "WHY"'
    )
    if (args.control is None) == (args.no_control is None):
        raise Refused(f"give exactly one of --control and --no-control; {known}")
    if args.control is None:
        return None
    if re.fullmatch(r"[0-9]+", args.control):
        # compared as text, so a number of any length is just no match
        number = args.control.lstrip("0")
        chosen = next((c for i, c in enumerate(controls, 1) if str(i) == number), None)
    else:
        chosen = next((c for c in controls if c == args.control), None)
    if chosen is None or not chosen.strip():
        raise Refused(f"--control {args.control!r} is not a control; {known}")
    return chosen


def rule_now(state: dict[str, Any], host: Host | None) -> dict[str, Any] | None:
    """The rule floor run again on today's facts, or None without host facts to run it on."""
    if host is None:
        return None
    priority, reason = rule_priority(
        state.get("cvss"),
        bool(state.get("kev")),
        host.meta.get("zone"),
        host.meta.get("criticality"),
    )
    return {"version": RULES_VERSION, "priority": priority, "reason": reason}


def basis(
    state: dict[str, Any] | None, analysis: dict[str, Any] | None, host: Host | None
) -> dict[str, Any]:
    """The facts of the pair now: its latest analysis, CVSS, KEV, and what depends on the host
    (None if the host is gone)."""
    state, analysis = state or {}, analysis or {}
    return {
        "analysis_id": state.get("analysis_id"),
        "final_priority": state.get("final_priority"),
        "cvss": state.get("cvss"),
        "kev": bool(state.get("kev")),
        "host_hash": host_hash(host_facts(host.meta)) if host else None,
        "software": analysis.get("cpes"),
        "rule": rule_now(state, host),
        "guard_result": analysis.get("guard_result"),
        "model": analysis.get("model"),
        "prompt_version": analysis.get("prompt_version"),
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
    control: str | None = None,
) -> dict[str, Any]:
    """Check the pair (or, for approve, the analysis) and build the decision row. Reads only."""
    if args.action == "approve":
        return approval_row(args, store)
    assert inventory is not None  # accept and revoke load it
    pair = f"{args.cve} on {args.host}"
    host = find_host(inventory, args.host)
    state = store.pair_state(args.cve, args.host)
    analysis = store.analysis_record(state["analysis_id"]) if state else None
    choice: dict[str, Any] = {}
    if args.action == "accept":
        if state is None:
            raise Refused(f"{pair} is not a known pair")
        if state["status"] != "open":
            raise Refused(f"{pair} is not open (retired: {state['retire_reason']})")
        cpes = (analysis or {}).get("cpes")
        if (
            not cpes
        ):  # the acceptance would be invalid at once (explain.acceptance_status)
            raise Refused(
                "the latest analysis of this finding "
                f"(cve.analyses#{state['analysis_id']}) stored no software; run the triage first"
            )
        gone = software_gone(cpes, host)
        if gone:
            raise Refused(
                f"the software of {args.host} changed after the last analysis "
                f"(cve.analyses#{state['analysis_id']} names {', '.join(gone)}); "
                "run the triage first"
            )
        reason = ACCEPTED
        choice = {"control": control, "no_control_reason": args.no_control}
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
            **choice,
            "basis": basis(state, analysis, host),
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
    acc.add_argument(
        "--control",
        help="the compensating control: its number in the asset's inventory list, or its exact text",
    )
    acc.add_argument(
        "--no-control",
        metavar="WHY",
        help="instead of --control: why the risk is accepted without one (1-500)",
    )
    acc.add_argument("--note", help="optional note (0-500)")
    rev.add_argument(
        "--note", required=True, help="why the acceptance is revoked (1-500)"
    )
    return ap


# ---------------------------------------------------------------- the login


def refuse_stored_password() -> None:
    """The old way (service cve-triage) and tests carry a login in the environment. A decision
    needs a password somebody types."""
    for name in ("PGPASSWORD", "DATABASE_URL"):
        if os.getenv(name):
            raise Refused(
                f"{name} is set, but a decision needs the password of {RISK_OWNER}, "
                f"typed by a person: {COMMAND} … ({DOCS})"
            )


def has_terminal() -> bool:
    return sys.stdin is not None and sys.stdin.isatty()


def ask_password() -> str:
    """One hidden prompt on the terminal; never a visible or piped password."""
    if not has_terminal():
        raise Refused(
            f"no terminal to type the password on; run it without -T and without a pipe: {COMMAND} …"
        )
    try:
        with warnings.catch_warnings():
            # getpass would fall back to a prompt that shows the password
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass(f"Password for {RISK_OWNER}: ")
    except getpass.GetPassWarning:
        raise Refused("this terminal cannot hide the password") from None
    except (KeyboardInterrupt, EOFError):
        print(file=sys.stderr)  # leave the prompt's line
        raise Refused("cancelled, no password typed") from None
    except UnicodeError:
        raise Refused("the password could not be read from the terminal") from None
    if not password:
        raise Refused("no password typed")
    return password


def connect(password: str) -> PostgresStore:
    """One try as the risk owner. psycopg has no error code for a failed connection, only the
    server's text."""
    import psycopg
    from psycopg.conninfo import make_conninfo

    try:
        return PostgresStore(
            make_conninfo(
                user=RISK_OWNER, password=password, connect_timeout=CONNECT_TIMEOUT_S
            )
        )
    except KeyboardInterrupt:
        raise Refused("cancelled while connecting") from None
    except Exception as exc:  # noqa: BLE001  (a traceback is no answer for a person)
        text = " ".join(str(exc).split()) if isinstance(exc, psycopg.Error) else ""
    if "is not permitted to log in" in text:
        raise Refused(f"the role {RISK_OWNER} is not switched on ({DOCS})")
    if "password authentication failed" in text:
        raise Refused(
            f"wrong password for {RISK_OWNER}, or the role is not switched on yet ({DOCS})"
        )
    if "permission denied for database" in text:
        raise missing_migration(os.getenv("PGDATABASE") or "unknown")
    detail = f": {text[:300]}" if text and password not in text else ""
    raise Refused(f"cannot connect to the database as {RISK_OWNER}{detail}")


def missing_migration(database: str) -> Refused:
    return Refused(f"apply {RISK_OWNER_MIGRATION} to this database ({database})")


@contextmanager
def database_errors() -> Iterator[None]:
    """A database error after the login is one line too, not a traceback."""
    try:
        yield
    except Exception as exc:
        import psycopg

        if isinstance(exc, UnicodeError):
            raise Refused("a text has characters the database cannot store") from None
        if not isinstance(exc, psycopg.Error):
            raise
        if exc.sqlstate:
            why = " ".join((exc.diag.message_primary or exc.sqlstate).split())
            raise Refused(f"the database refused: {why}") from None
        raise Refused(
            "the connection to the database failed; "
            "check with cve_triage.explain whether the decision was stored"
        ) from None


def open_risk_owner_store() -> PostgresStore:
    """Prompt, connect, and check the rights of the login before anything is read."""
    store = connect(ask_password())
    try:
        with database_errors():
            user, problems = risk_owner_problems(store.conn)
        if problems:
            raise Refused(
                f"the login {user} has rights it must not have ({', '.join(problems)}); see {DOCS}"
            )
    except MissingMigration as exc:
        store.close()
        raise missing_migration(str(exc)) from None
    except BaseException:
        store.close()
        raise
    return store


def load_inventory() -> Inventory:
    import yaml

    from cve_triage.triage import DEFAULT_INVENTORY

    path = os.getenv("CVE_INVENTORY") or DEFAULT_INVENTORY
    try:
        return Inventory.load(path)
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
        raise Refused(
            f"cannot read the inventory {path} ({type(exc).__name__})"
        ) from None


# ---------------------------------------------------------------- the command


def decide(
    args: argparse.Namespace, store: Store | None, inventory: Inventory | None
) -> int:
    """Everything that needs no database first, then the login, then the row."""
    if store is None:
        refuse_stored_password()
    check_limits(args)
    until, control = None, None
    if args.action == "accept":
        until = parse_until(args.until)
        warning = check_until(until, today_utc(), args.synthetic)
        if warning:
            print(warning, file=sys.stderr)
    if args.action != "approve":
        inventory = inventory or load_inventory()
        if args.action == "accept":
            control = choose_control(args, inventory)
    close = None
    if store is None:
        pg = open_risk_owner_store()
        store, close = pg, pg.close
    try:
        with database_errors():
            row = build_row(args, store, inventory, until, control)
            if args.dry_run:
                print(json.dumps({**row, "dry_run": True}, indent=2, default=str))
                return 0
            print(store.save_decision(row))
        return 0
    finally:
        if close is not None:
            close()


def main(
    argv: list[str] | None = None,
    store: Store | None = None,
    inventory: Inventory | None = None,
) -> int:
    """`store` is for tests: with it there is no prompt and no login."""
    args = parser().parse_args(argv)
    try:
        return decide(args, store, inventory)
    except Refused as e:
        print(f"refusing: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
