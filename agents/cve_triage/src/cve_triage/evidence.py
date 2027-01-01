"""The evidence pack: one finding, its facts with their sources, and seven fixed tests (PROJ-31, Q-2.7-03).

    ops/evidence-pack.sh CVE HOST [--at TIME] [--out FOLDER]     # on the host: both commands, and the two files
    python -m cve_triage.evidence pack CVE HOST [--at TIME] [--checkpoints -]
    python -m cve_triage.evidence render

`pack` reads everything in one read-only snapshot as the agent and prints JSON. Three steps: `collect` the facts,
`judge` them (the seven tests; no database, no clock, no environment), `build` the pack. `render` turns that JSON into
Markdown and never touches the database. No model call, no network.

The same snapshot, inventory file, register, ledger checkpoints and `--at` give the same bytes.

Exit 0: written, whatever the results are. Exit 1: unknown pair (`pack` only). Exit 2: could not read. Both one line.
See docs/cve-triage/evidence.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, NoReturn

import yaml

from cve_triage import explain, ledger
from cve_triage.assess import software_gone
from cve_triage.db import (
    DECISION,
    RISK_OWNER,
    RISK_OWNER_MIGRATION,
    RISK_REASONS,
    PostgresStore,
    Store,
    agent_problems,
    insert_columns,
    trigger_problem,
)
from cve_triage.decide import ACCEPTED
from cve_triage.matcher import Host, Inventory

FORMAT = "evidence-v1"
REGISTER = Path(__file__).with_name("controls.yaml")
UNKNOWN_PAIR = (
    "Unknown pair"  # ops/evidence-pack.sh takes exit 1 for it only with this line
)
MAX_AGE = timedelta(hours=48)

PASSED, FAILED, MISSING = "passed", "failed", "missing"
NOT_APPLICABLE = "not applicable"
RESULTS = (PASSED, FAILED, MISSING, NOT_APPLICABLE)  # the order of the first line
WORST_FIRST = (FAILED, MISSING, PASSED, NOT_APPLICABLE)

# Evidence without a row of its own
DECISIONS = "cve.current_decisions"
LEDGER, LEDGER_SOURCE = "cve.decision_ledger", "cve.ledger_source"
CHECKPOINTS = "signed ledger checkpoints"
RUNS = "cve.runs"
RIGHTS = "rights of the login"
TRIGGERS = "pg_catalog.pg_trigger"
NOTHING_FOUND, NOT_READ, NOT_CHECKED = (
    "nothing found",
    "could not be read",
    "not checked",
)
# The triggers that keep the events unchanged (T-07-02). The start check knows only the first one.
EVENT_TRIGGERS = (
    ("finding_events", "finding_events_append_only"),
    ("finding_events", "finding_events_no_truncate"),
)

LIMITS = (
    "This pack shows what was recorded and tested. It does not state that a requirement is met.",
    "The time of the pack (--at) moves only the date checks: the end date and the age of the last run. "
    + "It does not turn back the facts: they are those of the moment when the pack was written.",
)


class CannotRead(Exception):
    """Exit 2. Carries the one line."""


# ---------------------------------------------------------------- step 1: collect


@dataclass(frozen=True)
class Signatures:
    """What the host found out about the signed ledger checkpoints of this database."""

    valid: bool
    checkpoints: Mapping[int, str]  # number -> hash, only those with a valid signature


@dataclass(frozen=True)
class Facts:
    """Everything the tests and the pack know, read at one moment. None = could not be read (ledger, triggers,
    rights), not checked (signatures), or not there."""

    cve_id: str
    host_id: str
    at: datetime
    inventory: Inventory
    state: dict[str, Any]
    cve: dict[str, Any] | None
    decision: dict[str, Any] | None
    history: dict[str, list[dict[str, Any]]]
    analyses: dict[int, dict[str, Any]]
    last_run: dict[str, Any] | None
    database: str = ""
    ledger: ledger.Snapshot | None = None
    triggers_off: list[tuple[str, str]] | None = None
    rights: tuple[str, list[str]] | None = None
    signatures: Signatures | None = None

    @property
    def pair(self) -> tuple[str, str]:
        return self.cve_id, self.host_id

    @property
    def is_open(self) -> bool:
        return self.state["status"] == "open"

    @property
    def host(self) -> Host | None:
        return next((h for h in self.inventory.hosts if h.id == self.host_id), None)


def finding_facts(
    store: Store, inventory: Inventory, cve_id: str, host_id: str, at: datetime
) -> Facts | None:
    """What the store and the inventory say about one pair, or None for an unknown pair."""
    state = store.pair_state(cve_id, host_id)
    if state is None:
        return None
    history = store.pair_history(cve_id, host_id)
    records = {a["id"]: store.analysis_record(a["id"]) for a in history["analyses"]}
    return Facts(
        cve_id=cve_id,
        host_id=host_id,
        at=at,
        inventory=replace(inventory, path=None),  # no path of a computer in a pack
        state=state,
        cve=store.cve_facts(cve_id),
        decision=store.current_decision(cve_id, host_id),
        history=history,
        analyses={i: r for i, r in records.items() if r is not None},
        last_run=store.last_ok_run(),
    )


def attempt[T](conn: Any, read: Callable[[Any], T]) -> T | None:
    """One part that may fail without ending the transaction for the others."""
    import psycopg

    try:
        with conn.transaction():  # inside the one transaction: a savepoint
            return read(conn)
    except (psycopg.Error, ledger.CannotCheck):
        if conn.closed:  # that is no gap of this part
            raise
        return None


def collect(
    conn: Any,
    inventory: Inventory,
    cve_id: str,
    host_id: str,
    at: datetime,
    signatures: Signatures | None,
) -> Facts | None:
    """Read everything on `conn`, which is in one read-only transaction with one snapshot."""
    database = conn.execute("SELECT current_database()::text").fetchone()[0]
    with conn.cursor() as cur:
        if "recorded_by" not in insert_columns(cur):
            raise CannotRead(
                f"refusing: apply {RISK_OWNER_MIGRATION} to this database ({database})"
            )
    facts = finding_facts(PostgresStore(conn=conn), inventory, cve_id, host_id, at)
    if facts is None:
        return None
    return replace(
        facts,
        database=database,
        ledger=attempt(conn, ledger.read_ledger),
        triggers_off=attempt(conn, ledger.triggers_off),
        rights=attempt(conn, agent_problems),
        signatures=signatures,
    )


# ---------------------------------------------------------------- step 2: judge


@dataclass(frozen=True)
class Reason:
    result: str
    text: str
    sources: tuple[str, ...]  # keys of `evidence`


def worst(reasons: Iterable[Reason]) -> str:
    """`failed` wins over `missing`, `missing` over `passed`."""
    return min((r.result for r in reasons), key=WORST_FIRST.index)


def judge(f: Facts) -> dict[str, list[Reason]]:
    """The seven tests of the register: test id -> its reasons. Its result is the worst one of them."""
    return {
        "T-15-01": asset_and_version(f),
        "T-15-02": acceptance_runs(f),
        "T-15-03": facts_hold(f),
        "T-03-01": ledger_intact_and_signed(f),
        "T-03-02": decisions_in_ledger(f),
        "T-07-01": authorised_person(f),
        "T-07-02": agent_cannot_decide(f),
    }


def explained(f: Facts) -> dict[str, Any]:
    """The explanation of `cve_triage.explain` for the day of the pack."""
    return explain.explanation(
        f.state,
        f.decision,
        f.history,
        f.inventory,
        f.cve_id,
        f.host_id,
        f.at.date(),
    )


def event_src(event_id: int) -> str:
    return explain.row_src("finding_events", event_id)


def analysis_src(analysis_id: Any) -> str:
    return explain.row_src("analyses", analysis_id)


def record_src(r: ledger.Record) -> str:
    return f"ledger record #{r.seq}"


def cve_src(f: Facts) -> str:
    return f"cve.cves#{f.cve_id}"


def host_src(f: Facts) -> str:
    return f"inventory#{f.host_id}"


def run_src(f: Facts) -> str:
    return f"{RUNS}#{f.last_run['id']}" if f.last_run else RUNS


def asset_and_version(f: Facts) -> list[Reason]:
    """T-15-01"""
    out = []
    host, latest = f.host, f.analyses.get(f.state["analysis_id"])
    if host is None:
        out.append(Reason(MISSING, "The asset is not in the inventory", (host_src(f),)))
    else:
        out.append(Reason(PASSED, "The asset is in the inventory", (host_src(f),)))
    if f.cve is None:
        out.append(Reason(MISSING, "The CVE facts are not stored", (cve_src(f),)))
    else:
        out.append(Reason(PASSED, "The CVE facts are stored", (cve_src(f),)))
    src = analysis_src(f.state["analysis_id"])
    names = (latest or {}).get("cpes")
    if not isinstance(names, list) or not names:
        text = "The latest analysis names no affected software"
        out.append(Reason(MISSING, text, (src,)))
    elif host is not None:
        gone = software_gone(names, host)
        out += [
            Reason(
                MISSING,
                f"The latest analysis names software that is not in the inventory entry any more: {name}",
                (src, host_src(f)),
            )
            for name in gone
        ]
        if not gone:
            text = f"The inventory entry lists all software that the latest analysis names ({len(names)})"
            out.append(Reason(PASSED, text, (src, host_src(f))))
    out.append(last_run_age(f))
    return out


def last_run_age(f: Facts) -> Reason:
    if f.last_run is None:
        return Reason(MISSING, "There is no successful triage run", (RUNS,))
    run = f"The last successful triage run ended at {utc(f.last_run['window_end'])}"
    age = f.at - f.last_run["window_end"]
    if age > MAX_AGE:
        text = f"{run}. It is old: more than 48 hours before the time of the pack"
        return Reason(MISSING, text, (run_src(f),))
    when = "after" if age < timedelta(0) else "at most 48 hours before"
    return Reason(PASSED, f"{run}, {when} the time of the pack", (run_src(f),))


def not_open(f: Facts) -> list[Reason]:
    retired = [e["id"] for e in f.history["events"] if e["event"] == "retired"]
    src = event_src(retired[-1]) if retired else analysis_src(f.state["analysis_id"])
    return [Reason(NOT_APPLICABLE, "The finding is not open any more", (src,))]


def no_acceptance(f: Facts) -> list[Reason]:
    """Why there is no acceptance to look at; [] if there is one."""
    if f.decision is None:
        text = "There is no risk decision for this finding"
        return [Reason(MISSING, text, (DECISIONS,))]
    if f.decision["reason"] != ACCEPTED:
        text = f"The acceptance was revoked on {explain._day(f.decision['created_at'])}"
        return [Reason(MISSING, text, (event_src(f.decision["id"]),))]
    return []


def acceptance_runs(f: Facts) -> list[Reason]:
    """T-15-02"""
    if not f.is_open:
        return not_open(f)
    if f.decision is None or no_acceptance(f):
        return no_acceptance(f)
    src = (event_src(f.decision["id"]),)
    expiry = next(c for c in explained(f)["validity_checks"] if c["name"] == "expiry")
    runs = (
        "The end date has not passed" if expiry["passed"] else "The end date has passed"
    )
    out = [
        Reason(
            PASSED if expiry["passed"] else FAILED, f"{runs}: {expiry['value']}", src
        )
    ]
    rationale = f.decision.get("rationale") or {}
    if rationale.get("control"):
        text = f"It names a compensating control: {rationale['control']}"
        out.append(Reason(PASSED, text, src))
    elif explain.without_control(rationale):
        text = f"It names no compensating control. The reason given: {rationale['no_control_reason']}"
        out.append(Reason(MISSING, text, src))
    else:
        text = f"Its compensating control is {explain.control_text(rationale)}"
        out.append(Reason(MISSING, text, src))
    return out


def facts_hold(f: Facts) -> list[Reason]:
    """T-15-03: every check of the acceptance status but the end date, and the facts that it could not check."""
    if not f.is_open:
        return not_open(f)
    if f.decision is None or no_acceptance(f):
        return no_acceptance(f)
    decision = event_src(f.decision["id"])
    rationale = f.decision.get("rationale") or {}
    base = rationale.get("basis") or {}
    checks = [c for c in explained(f)["validity_checks"] if c["name"] != "expiry"]
    # the acceptance status reads these two as "not in KEV" and "no score"
    not_recorded = {
        "kev": base.get("kev") is None,
        "cvss": "cvss" not in base,
    }
    out = []
    for c in checks:
        sources = tuple(dict.fromkeys((decision, check_src(f, c))))
        if c["passed"] and not not_recorded.get(c["name"]):
            out.append(Reason(PASSED, f"{c['title']}: {c['value']}", sources))
            continue
        why = c["value"]
        if c["passed"]:
            text = f"accepted {c['title']} not recorded"
        else:
            text = explain.failure(c)
            if c["name"] == "host" and f.host and not base.get("host_hash"):
                why = "the decision stored no asset facts to compare with"
            if why != text:
                text = f"{text} ({why})"
        out.append(Reason(FAILED, text, sources))
    if "software" not in {c["name"] for c in checks}:  # from before migration 008
        never = ["software", "login"]
        if not rationale.get("control"):
            never.insert(1, "compensating control")
        text = f"Never stored, so not checked: {', '.join(never)} (decision from before migration 008)"
        out.append(Reason(MISSING, text, (decision,)))
    return out


def check_src(f: Facts, check: dict[str, Any]) -> str:
    """The evidence behind a check of the acceptance status."""
    if check["name"] in ("kev", "cvss"):  # explain names the public page
        return cve_src(f)
    if check["name"] == "priority":  # the analysis of the decision can be unknown
        known = {analysis_src(i) for i in f.analyses}
        known |= {event_src(e["id"]) for e in f.history["events"]}
        latest = analysis_src(f.state["analysis_id"])
        return check["source"] if check["source"] in known else latest
    return check["source"]


def own_ledger(f: Facts) -> ledger.Snapshot:
    """Records and recorded events of this finding. One that was moved from or to it is in here too."""
    assert f.ledger is not None
    s = f.ledger
    mine = {i for i, c in s.source.items() if ledger.finding(c) == f.pair}
    mine |= {r.event_id for r in s.records if ledger.finding(r.content) == f.pair}
    return ledger.Snapshot(
        records=[r for r in s.records if r.event_id in mine],
        source={i: c for i, c in s.source.items() if i in mine},
        existing=s.existing,
    )


def risk_events(f: Facts) -> list[dict[str, Any]]:
    """Every risk decision of the finding. An approval is none."""
    return [
        e
        for e in f.history["events"]
        if e["event"] == DECISION and e["reason"] in RISK_REASONS
    ]


def risk_records(f: Facts, own: ledger.Snapshot) -> list[ledger.Record]:
    """Ledger records that say: a risk decision about this finding."""
    return [
        r
        for r in own.records
        if ledger.finding(r.content) == f.pair
        and json.loads(r.content).get("reason") in RISK_REASONS
    ]


def ledger_not_read(more: str = "") -> Reason:
    text = f"The ledger could not be read: migration 010 is missing, or the agent may not read it{more}"
    return Reason(MISSING, text, (LEDGER,))


def ledger_intact_and_signed(f: Facts) -> list[Reason]:
    """T-03-01, for the whole ledger"""
    out = []
    signed = f.signatures.checkpoints if f.signatures else {}
    if f.ledger is None:
        out.append(ledger_not_read())
    else:
        off = {trigger_problem(*t) for t in f.ledger.triggers_off}
        unfit = set(ledger.checkpoint_problems(f.ledger.records, signed))
        problems = ledger.check(f.ledger, signed)
        for p in problems:
            more = (
                TRIGGERS if p in off else CHECKPOINTS if p in unfit else LEDGER_SOURCE
            )
            out.append(Reason(FAILED, p, (LEDGER, more)))
        if not problems:
            n = ledger.count(len(f.ledger.records), "record")
            text = f"The whole ledger is intact ({n})"
            out.append(Reason(PASSED, text, (LEDGER, LEDGER_SOURCE, TRIGGERS)))
    if f.signatures is None:
        text = "The signatures of the ledger checkpoints were not checked"
        out.append(Reason(MISSING, text, (CHECKPOINTS,)))
    elif not f.signatures.valid:
        text = "At least one signed ledger checkpoint has no valid signature"
        out.append(Reason(FAILED, text, (CHECKPOINTS,)))
    elif not signed:
        text = "There is no signed ledger checkpoint yet"
        out.append(Reason(MISSING, text, (CHECKPOINTS,)))
    else:
        text = f"All signatures are valid ({ledger.count(len(signed), 'ledger checkpoint')})"
        out.append(Reason(PASSED, text, (CHECKPOINTS,)))
        if f.ledger is not None:
            out.append(coverage(f, max(signed)))
    return out


def coverage(f: Facts, newest_signed: int) -> Reason:
    records = own_ledger(f).records
    if not records:
        text = "The ledger has no record of this finding that a ledger checkpoint would have to cover"
        return Reason(PASSED, text, (LEDGER, CHECKPOINTS))
    newest = max(records, key=lambda r: r.seq)
    sources = (record_src(newest), CHECKPOINTS)
    if newest.seq > newest_signed:
        text = (
            f"No signed ledger checkpoint covers record #{newest.seq} yet, the newest one of this finding. "
            f"The newest ledger checkpoint is for record #{newest_signed}"
        )
        return Reason(MISSING, text, sources)
    text = (
        f"The newest signed ledger checkpoint, for record #{newest_signed}, covers all records of this finding "
        f"(newest: #{newest.seq})"
    )
    return Reason(PASSED, text, sources)


def decisions_in_ledger(f: Facts) -> list[Reason]:
    """T-03-02, for this finding only"""
    if f.ledger is None:
        return [ledger_not_read()]
    own = own_ledger(f)
    events = {e["id"] for e in f.history["events"]}
    record_of = {r.event_id: r for r in own.records}

    def sources(event_id: int) -> tuple[str, ...]:
        record = record_of.get(event_id)
        return (
            record_src(record) if record else LEDGER,
            event_src(event_id) if event_id in events else LEDGER_SOURCE,
        )

    problems = ledger.event_problems(own)
    # only if somebody changed the view: it leaves out a decision that is there
    problems += [
        (e["id"], f"event #{e['id']} has no record")
        for e in risk_events(f)
        if e["id"] not in own.source and e["id"] not in record_of
    ]
    out = [Reason(FAILED, text, sources(i)) for i, text in problems]
    if not risk_events(f) and not risk_records(f, own):
        if not own.records:
            text = "There was never a risk decision for this finding, neither in the events nor in the ledger"
            return [Reason(NOT_APPLICABLE, text, (DECISIONS, LEDGER))]
        # state events are recorded only for a finding that has a risk decision
        text = "The ledger has records of this finding, but the risk decision they belong to is gone"
        out.append(Reason(FAILED, text, tuple(map(record_src, own.records))))
    bad = {i for i, _ in problems}
    out += [
        Reason(
            PASSED,
            f"record #{r.seq} has the same content as event #{r.event_id}",
            sources(r.event_id),
        )
        for r in own.records
        if r.event_id not in bad and r.event_id in own.source
    ]
    return out


def authorised_person(f: Facts) -> list[Reason]:
    """T-07-01"""
    out = []
    decisions = risk_events(f)
    for e in decisions:
        what = f"Decision #{e['id']} ({e['reason']})"
        login, src = e.get("recorded_by"), (event_src(e["id"]),)
        if login is None:
            text = f"{what}: its login was never stored (from before migration 008)"
            out.append(Reason(MISSING, text, src))
        elif login != RISK_OWNER:
            text = f"{what} was written with another login: {login}"
            out.append(Reason(FAILED, text, src))
        else:
            out.append(
                Reason(PASSED, f"{what} was written with the login {login}", src)
            )
    if f.ledger is None:
        more = ". So a removed decision can't be ruled out"
        return [*out, ledger_not_read(more)]
    now = {e["id"] for e in decisions}
    out += [
        Reason(
            FAILED,
            f"The ledger has a risk decision for this finding in record #{r.seq}, but event #{r.event_id} is gone or "
            "is no risk decision of this finding any more",
            (record_src(r), LEDGER_SOURCE),
        )
        for r in risk_records(f, own_ledger(f))
        if r.event_id not in now
    ]
    if not out:
        text = "There is no risk decision for this finding"
        out.append(Reason(MISSING, text, (DECISIONS,)))
    return out


def agent_cannot_decide(f: Facts) -> list[Reason]:
    """T-07-02"""
    out = []
    off = [trigger_problem(*t) for t in f.triggers_off or [] if t in EVENT_TRIGGERS]
    if f.rights is None:
        text = "The rights of the agent's login could not be read"
        out.append(Reason(MISSING, text, (RIGHTS,)))
    else:
        login, problems = f.rights
        out += [
            Reason(FAILED, f"Login {login}: {p}", (RIGHTS,))
            for p in problems
            if p not in off
        ]
        if not problems:
            text = f"Login {login} can't write a decision or change stored events, and has no other right that the start check forbids"
            out.append(Reason(PASSED, text, (RIGHTS,)))
    out += [Reason(FAILED, p, (TRIGGERS,)) for p in off]
    if f.triggers_off is None:
        text = "The triggers that keep the events unchanged could not be read"
        out.append(Reason(MISSING, text, (TRIGGERS,)))
    elif not off:
        text = "The triggers that keep the events unchanged are on"
        out.append(Reason(PASSED, text, (TRIGGERS,)))
    return out


# ---------------------------------------------------------------- step 3: build


def utc(t: datetime) -> str:
    return t.astimezone(UTC).isoformat().replace("+00:00", "Z")


def plain_data(v: Any) -> Any:
    if isinstance(v, datetime):
        return utc(v)
    if isinstance(v, date):
        return v.isoformat()
    return str(v)


def digest(v: Any) -> str:
    """SHA-256 of the fields read, as JSON with sorted keys and times in UTC."""
    text = json.dumps(v, sort_keys=True, ensure_ascii=False, default=plain_data)
    return hashlib.sha256(text.encode()).hexdigest()


# What the hash of an analysis and of an event covers. Nothing that changes later, such as the trust tier
ANALYSIS_FIELDS = (
    "cve_id",
    "host_id",
    "final_priority",
    "rule_priority",
    "guard_result",
    "needs_review",
    "model",
    "prompt_version",
    "cpes",
)


def evidence(f: Facts) -> dict[str, dict[str, Any]]:
    """Every piece of evidence by its source, in the order of its numbers."""
    out: dict[str, dict[str, Any]] = {}

    def found(source: str, time: datetime | str | None, sha256: str) -> None:
        out[source] = {
            "source": source,
            "status": "found",
            "time": utc(time) if isinstance(time, datetime) else time,
            "sha256": sha256,
        }

    def nothing(source: str, status: str = NOTHING_FOUND) -> None:
        out[source] = {
            "source": source,
            "status": status,
            "time": None,
            "sha256": None,
        }

    if f.cve is None:
        nothing(cve_src(f))
    else:
        fields = {k: f.cve[k] for k in ("cve_id", "cvss", "kev_added")}
        found(cve_src(f), f.cve["updated_at"], digest(fields))
    for a in f.history["analyses"]:
        record = f.analyses.get(a["id"]) or {}
        fields = {k: a[k] for k in ("id", "run_id", "created_at")}
        fields |= {k: record.get(k) for k in ANALYSIS_FIELDS}
        found(analysis_src(a["id"]), a["created_at"], digest(fields))
    if analysis_src(f.state["analysis_id"]) not in out:
        nothing(analysis_src(f.state["analysis_id"]))
    if f.decision is None:
        nothing(DECISIONS)
    for e in f.history["events"]:
        fields = {"cve_id": f.cve_id, "host_id": f.host_id, **e}
        found(event_src(e["id"]), e["created_at"], digest(fields))
    if f.last_run is None:
        nothing(RUNS)
    else:
        fields = {**f.last_run, "status": "ok"}
        found(run_src(f), f.last_run["window_end"], digest(fields))
    if f.host is None:
        nothing(host_src(f))
    else:
        found(host_src(f), None, f.inventory.sha256 or "")
    ledger_evidence(f, found, nothing)
    if f.triggers_off is None:
        nothing(TRIGGERS, NOT_READ)
    else:
        off = sorted(name for _, name in f.triggers_off)
        names = sorted(name for _, name in ledger.TRIGGERS)
        found(TRIGGERS, None, digest({"checked": names, "off": off}))
    if f.rights is None:
        nothing(RIGHTS, NOT_READ)
    else:
        login, problems = f.rights
        found(RIGHTS, None, digest({"login": login, "problems": problems}))
    return out


def ledger_evidence(
    f: Facts, found: Callable[..., None], nothing: Callable[..., None]
) -> None:
    if f.ledger is None:
        nothing(LEDGER, NOT_READ)
    elif not f.ledger.records:
        nothing(LEDGER)
    else:
        rows = [vars(r) for r in f.ledger.records]
        found(LEDGER, f.ledger.records[-1].recorded_at, digest(rows))
    if f.ledger is not None:
        for r in own_ledger(f).records:
            sha = hashlib.sha256(r.content.encode()).hexdigest()
            found(record_src(r), r.recorded_at, sha)
        if f.ledger.source:
            source = [[i, c] for i, c in sorted(f.ledger.source.items())]
            found(LEDGER_SOURCE, None, digest(source))
        else:
            nothing(LEDGER_SOURCE)
    if f.signatures is None:
        nothing(CHECKPOINTS, NOT_CHECKED)
    elif f.signatures.valid and not f.signatures.checkpoints:
        nothing(CHECKPOINTS)
    else:
        signed = [[n, h] for n, h in sorted(f.signatures.checkpoints.items())]
        fields = {"valid": f.signatures.valid, "checkpoints": signed}
        found(CHECKPOINTS, None, digest(fields))


def build(f: Facts, register: bytes) -> dict[str, Any]:
    """The whole pack. The numbers in the keys keep the order of the sections when the keys are sorted."""
    r = yaml.safe_load(register)
    tests = {t["id"]: t for t in r["tests"]}
    reasons, known, about = judge(f), evidence(f), explained(f)
    ids = {source: f"E{n}" for n, source in enumerate(known, 1)}

    def line(reason: Reason) -> dict[str, Any]:
        return {
            "result": reason.result,
            "text": reason.text,
            "evidence": [ids[s] for s in reason.sources],
        }

    results = {t: worst(reasons[t]) for c in r["controls"] for t in c["tests"]}
    counted = Counter(results.values())
    return {
        "1_head": {
            "format": FORMAT,
            "cve_id": f.cve_id,
            "host_id": f.host_id,
            "status": "open" if f.is_open else "not open",
            "database": f.database,
            "estate": "synthetic estate",
            "at": utc(f.at),
            "last_successful_run": f.last_run
            and {"id": f.last_run["id"], "ended_at": utc(f.last_run["window_end"])},
            "register": {
                "version": r["version"],
                "sha256": hashlib.sha256(register).hexdigest(),
            },
        },
        "2_answer": {
            "text": about["answer"]["text"],
            "evidence": [cite(f, ids, about["answer"]["source"])],
        },
        "3_results": {
            "numbers": ", ".join(f"{counted[x]} {x}" for x in RESULTS if counted[x]),
            "controls": [
                {
                    "id": c["id"],
                    "name": c["name"],
                    "tests": [
                        {
                            "id": t,
                            "name": tests[t]["name"],
                            "result": results[t],
                            "reasons": [line(x) for x in reasons[t]],
                        }
                        for t in c["tests"]
                    ],
                }
                for c in r["controls"]
            ],
        },
        "4_missing": [
            {"test": t, **line(x)}
            for t in results
            for x in reasons[t]
            if x.result in (FAILED, MISSING)
        ],
        "5_decision": decision_section(f, ids, about),
        "6_requirements": [requirements(c, r["editions"]) for c in r["controls"]],
        "7_evidence": [{"id": ids[s], **item} for s, item in known.items()],
        "8_limits": [
            LIMITS[0],
            *(f"{t}: {tests[t]['limit']}" for t in results if "limit" in tests[t]),
            *LIMITS[1:],
        ],
    }


def cite(f: Facts, ids: Mapping[str, str], source: str) -> str:
    """The evidence number for a source of the explanation. A history item has more than one source: the row
    itself comes first. The run and the trace are left out."""
    first = source.split(", ")[0]
    if first in ids:
        return ids[first]
    return ids[analysis_src(f.state["analysis_id"])]  # cve.current_findings


def decision_section(
    f: Facts, ids: Mapping[str, str], about: dict[str, Any]
) -> dict[str, Any]:
    def facts(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {
                "name": x["name"],
                "value": x["value"],
                "evidence": [cite(f, ids, x["source"])],
            }
            for x in items
        ]

    decision = about["decision"]
    return {
        "recorded": decision is not None,
        "synthetic": bool(decision and decision["synthetic"]),
        "acceptance_status": about["acceptance_status"],
        "facts": facts(decision["facts"] if decision else []),
        "facts_at_decision": facts(about["facts_at_decision"]),
        "validity_checks": [
            {
                "name": c["title"],
                "result": PASSED if c["passed"] else FAILED,
                "value": c["value"],
                "evidence": [ids[check_src(f, c)]],
            }
            for c in about["validity_checks"]
        ],
        "history": [
            {
                "date": h["date"],
                "kind": h["kind"],
                "value": h["value"],
                "actor": h["actor"],
                "login": h.get("login"),
                "evidence": [cite(f, ids, h["source"])],
            }
            for h in about["history"]
        ],
    }


SUCCESSOR_SOURCES = {"bsi_draft": "BSI draft mapping", "own": "our own proposal"}
BASIS = {
    "full_text": "the requirement was read",
    "summary": "a summary was read",
    "title_only": "only the public title was read",
}


def requirements(control: dict[str, Any], editions: dict[str, Any]) -> dict[str, Any]:
    out = {k: control[k] for k in ("id", "name", "goal", "scope", "owner_role", "gap")}
    out["references"] = []
    for x in control["references"]:
        edition = editions[x["edition"]]
        ref = {k: x[k] for k in ("ref", "relation", "basis", "why", "gap")}
        ref["edition"] = f"{edition['title']}, {edition['edition']}"
        ref["title"] = x.get("title")
        ref["level"] = x.get("level")
        ref["basis_text"] = BASIS[x["basis"]]
        if "successor" in x:
            ref["grundschutz_plus_plus"] = [
                {"ref": s["ref"], "source": SUCCESSOR_SOURCES[s["source"]]}
                for s in x["successor"]
            ]
        out["references"].append(ref)
    return out


def as_json(pack: dict[str, Any]) -> bytes:
    """One form for the same content: sorted keys, UTF-8, one line feed at the end."""
    text = json.dumps(
        pack, sort_keys=True, indent=2, ensure_ascii=False, default=plain_data
    )
    return f"{text}\n".encode()


# ---------------------------------------------------------------- render

_LINK = re.compile(r"(?=://)|(?<=www)(?=\.)", re.IGNORECASE)
_EVIDENCE_ID = re.compile(r"E[1-9][0-9]*")


def safe(value: Any) -> str:
    """Any value of the JSON as inert Markdown: `explain.plain`, and no address turns into a link. Control and
    direction characters are replaced: they could hide or reorder text."""
    text = " ".join(str(value).split())
    text = "".join(
        "\ufffd" if unicodedata.category(c) in ("Cc", "Cf", "Cs") else c for c in text
    )
    return _LINK.sub(r"\\", explain.plain(text))


def refs(item: dict[str, Any]) -> str:
    """Evidence numbers as code, which escaped text can't imitate."""
    for e in item["evidence"]:
        if not _EVIDENCE_ID.fullmatch(e):
            raise ValueError("no evidence number")
    return " ".join(f"`{e}`" for e in item["evidence"])


def render(pack: dict[str, Any], sha256: str) -> str:
    """The Markdown for a pack. `sha256`: of the JSON it came from."""
    head, results = pack["1_head"], pack["3_results"]
    if head["format"] != FORMAT:
        raise ValueError("another format")
    lines = [f"# Evidence pack: {safe(head['cve_id'])} on {safe(head['host_id'])}", ""]
    if head["status"] != "open":
        lines += ["**This finding is not open any more.**", ""]
    run, register = head["last_successful_run"], head["register"]
    last = f"#{run['id']}, ended at {run['ended_at']}" if run else "none"
    lines += [
        f"- Finding: {safe(head['cve_id'])} on {safe(head['host_id'])}, {safe(head['status'])}",
        f"- Estate database: {safe(head['database'])} ({safe(head['estate'])})",
        f"- Time of the pack: {safe(head['at'])}",
        f"- Last successful triage run: {safe(last)}",
        f"- Control register: version {safe(register['version'])}, SHA-256 {safe(register['sha256'])}",
        f"- Format: {safe(head['format'])}",
        "",
        "## Answer",
        "",
        f"{safe(pack['2_answer']['text'])} {refs(pack['2_answer'])}",
        "",
        "## Results",
        "",
        safe(results["numbers"]),
    ]
    for c in results["controls"]:
        lines += ["", f"### {safe(c['id'])} {safe(c['name'])}"]
        for t in c["tests"]:
            lines += [
                "",
                f"**{safe(t['id'])} {safe(t['name'])}: {safe(t['result'])}**",
                "",
                *(_reason(x) for x in t["reasons"]),
            ]
    lines += ["", "## What is missing", ""]
    lines += [f"- {safe(x['test'])}, {_reason(x)[2:]}" for x in pack["4_missing"]] or [
        "Nothing is missing and no test failed."
    ]
    lines += _decision(pack["5_decision"])
    lines += ["", "## Requirements"]
    for c in pack["6_requirements"]:
        lines += _control(c)
    lines += ["", "## Evidence", ""]
    for e in pack["7_evidence"]:
        line = f"- {refs({'evidence': [e['id']]})} {safe(e['source'])}: "
        if e["status"] == "found":
            time = f"time {safe(e['time'])}" if e["time"] else "no time stored"
            line += f"{time}, SHA-256 {safe(e['sha256'])}"
        else:
            line += safe(e["status"])
        lines.append(line)
    lines += ["", "## Limits", "", *(f"- {safe(x)}" for x in pack["8_limits"])]
    lines += ["", f"SHA-256 of the JSON this was made from: {safe(sha256)}"]
    return "\n".join(lines) + "\n"


def _reason(x: dict[str, Any]) -> str:
    return f"- {safe(x['result'])}: {safe(x['text'])} {refs(x)}"


def _decision(d: dict[str, Any]) -> list[str]:
    def facts(items: list[dict[str, Any]]) -> list[str]:
        return [f"- {safe(x['name'])}: {safe(x['value'])} {refs(x)}" for x in items]

    lines = ["", "## The decision", ""]
    if not d["recorded"]:
        lines.append("No risk decision is recorded for this finding.")
    else:
        if d["synthetic"]:
            lines += ["(synthetic demo decision)", ""]
        lines += facts(d["facts"])
        lines += ["", "### Facts at the decision", "", *facts(d["facts_at_decision"])]
    lines += ["", "### Validity checks", ""]
    lines += [
        f"- {safe(c['name'])}: {safe(c['result'])} ({safe(c['value'])}) {refs(c)}"
        for c in d["validity_checks"]
    ] or [
        f"Not evaluated: acceptance status {safe(d['acceptance_status'])}."
        if d["acceptance_status"]
        else "Not evaluated: the finding is not open."
    ]
    lines += ["", "### History, oldest first", ""]
    for h in d["history"]:
        by = f" by {safe(h['actor'])}" if h["actor"] else ""
        login = f" (login {safe(h['login'])})" if h["login"] else ""
        lines.append(
            f"- {safe(h['date'])} {safe(h['kind'])}: {safe(h['value'])}{by}{login} {refs(h)}"
        )
    return lines


def _control(c: dict[str, Any]) -> list[str]:
    lines = [
        "",
        f"### {safe(c['id'])} {safe(c['name'])}: requirements",
        "",
        f"- Goal: {safe(c['goal'])}",
        f"- Scope: {safe(c['scope'])}",
        f"- Owner: {safe(c['owner_role'])}",
        f"- Open gap: {safe(c['gap'])}",
    ]
    for r in c["references"]:
        name = f"{r['ref']} {r['title']}" if r["title"] else r["ref"]
        level = f", level {r['level']}" if r["level"] else ""
        lines += [
            "",
            f"**{safe(name)}** ({safe(r['edition'] + level)})",
            "",
            f"- Relation: {safe(r['relation'])}. Basis: {safe(r['basis'])}, {safe(r['basis_text'])}",
            f"- Why: {safe(r['why'])}",
            f"- Gap: {safe(r['gap'])}",
        ]
        if "grundschutz_plus_plus" in r:
            next_ones = ", ".join(
                f"{safe(s['ref'])} ({safe(s['source'])})"
                for s in r["grundschutz_plus_plus"]
            )
            lines.append(f"- Grundschutz++: {next_ones or 'no successor named'}")
    return lines


# ---------------------------------------------------------------- the commands


def read_at(text: str | None) -> datetime:
    """The time of the pack: UTC, without parts of a second. The only place that asks the clock."""
    if text is None:
        return datetime.now(UTC).replace(microsecond=0)
    try:
        at = datetime.fromisoformat(text)
        if at.tzinfo is None:
            raise ValueError
        return at.astimezone(UTC).replace(microsecond=0)
    except (ValueError, OverflowError):
        raise CannotRead(
            "refusing: --at must be an ISO time with a time zone, such as 2027-01-12T08:00:00Z"
        ) from None


def read_signatures(data: bytes) -> Signatures:
    """`signatures valid` or `signatures broken`, then `NUMBER HASH` lines. Strange input is not repeated."""
    try:
        first, _, rest = data.decode().partition("\n")
        valid = {"signatures valid": True, "signatures broken": False}[first]
        return Signatures(valid, ledger.read_checkpoints(rest))
    except (UnicodeDecodeError, KeyError, ledger.CannotCheck):
        raise CannotRead(
            "refusing: the input is not what ops/ledger-check.sh --list prints"
        ) from None


def load_inventory() -> Inventory:
    from cve_triage.triage import DEFAULT_INVENTORY

    try:
        return Inventory.load(os.getenv("CVE_INVENTORY") or DEFAULT_INVENTORY)
    except Exception as exc:  # noqa: BLE001 - its text can name a path
        raise CannotRead(
            f"refusing: the inventory file could not be read ({type(exc).__name__})"
        ) from None


def run_pack(args: argparse.Namespace) -> int:
    at = read_at(args.at)
    signatures = read_signatures(sys.stdin.buffer.read()) if args.checkpoints else None
    inventory = load_inventory()
    with ledger.agent_connection() as conn:
        facts = collect(conn, inventory, args.cve, args.host, at, signatures)
    if facts is None:
        print(UNKNOWN_PAIR, file=sys.stderr)
        return 1
    sys.stdout.buffer.write(as_json(build(facts, REGISTER.read_bytes())))
    sys.stdout.buffer.flush()
    return 0


def run_render() -> int:
    data = sys.stdin.buffer.read()
    try:
        text = render(json.loads(data), hashlib.sha256(data).hexdigest())
    except Exception:  # noqa: BLE001 - whatever is wrong, the input is not repeated
        raise CannotRead(
            f"refusing: the input is no evidence pack of the format {FORMAT}"
        ) from None
    sys.stdout.buffer.write(text.encode())
    sys.stdout.buffer.flush()
    return 0


class OneLineParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.exit(2, f"refusing: {' '.join(self.format_usage().split())}\n")


def main(argv: list[str] | None = None) -> int:
    ap = OneLineParser(
        prog="python -m cve_triage.evidence",
        description="Evidence pack for one finding. Read-only.",
    )
    sub = ap.add_subparsers(dest="action", required=True)
    p = sub.add_parser("pack", help="read the database and print the pack as JSON")
    p.add_argument("cve", help="CVE id, e.g. CVE-2026-1001")
    p.add_argument("host", help="host id from the inventory")
    p.add_argument("--at", help="ISO time with a time zone for the date checks")
    p.add_argument(
        "--checkpoints",
        choices=["-"],
        help="read what ops/ledger-check.sh --list printed, from stdin",
    )
    sub.add_parser("render", help="the JSON on stdin as Markdown, without a database")
    args = ap.parse_args(argv)
    try:
        return run_pack(args) if args.action == "pack" else run_render()
    except (CannotRead, ledger.CannotCheck) as exc:
        print(" ".join(str(exc).split()), file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - Python would end with 1: an unknown pair
        print(
            f"refusing: the evidence pack failed ({type(exc).__name__})",
            file=sys.stderr,
        )
    return 2


if __name__ == "__main__":
    sys.exit(main())
