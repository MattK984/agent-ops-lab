"""Made-up facts for the evidence pack (PROJ-31), without a database: a story from test_decision_cases, and a ledger
with the same hashes as migration 010 writes."""

import json
from dataclasses import replace
from datetime import UTC, datetime, time, timedelta

from test_decision_cases import CVE, Story

from cve_triage import evidence, ledger
from cve_triage.db import DECISION, RISK_REASONS

LOGIN = "cve_agent"


def noon(day):
    return datetime.combine(day, time(12), UTC)


def content(e):
    """As cve.ledger_source builds it."""
    fields = {
        **{k: e[k] for k in ("id", "run_id", "cve_id", "host_id", "event", "reason")},
        **{k: e[k] for k in ("detail", "actor", "rationale", "recorded_by")},
        "valid_until": e["valid_until"] and e["valid_until"].isoformat(),
        "created_at": evidence.utc(e["created_at"]),
    }
    return json.dumps(fields, sort_keys=True)


def chain(rows):
    """Records for (event id, content, time), numbered from 1."""
    records, before = [], ledger.NO_HASH
    for seq, (event_id, text, at) in enumerate(rows, 1):
        r = ledger.Record(seq, event_id, text, at, before, "")
        r = replace(r, hash=ledger.record_hash(r))
        records.append(r)
        before = r.hash
    return records


def ledger_of(events):
    """An intact ledger with every risk decision, and the state events of their findings."""
    decided = {
        (e["cve_id"], e["host_id"]) for e in events if e["reason"] in RISK_REASONS
    }
    mine = [
        e
        for e in events
        if e["reason"] in RISK_REASONS
        or (e["event"] != DECISION and (e["cve_id"], e["host_id"]) in decided)
    ]
    source = {e["id"]: content(e) for e in mine}
    return ledger.Snapshot(
        records=chain([(e["id"], content(e), content_time(e)) for e in mine]),
        source=source,
        existing={e["id"] for e in events},
    )


def content_time(e):
    return e["created_at"].strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def signed(snapshot, *numbers):
    """Valid signed ledger checkpoints for these records; without a number for the last one."""
    numbers = numbers or (len(snapshot.records),)
    hashes = {r.seq: r.hash for r in snapshot.records if r.seq in numbers}
    return evidence.Signatures(True, hashes)


def played(asset, steps, today, more=None):
    """The facts of a finding after these steps: everything else is in order. `more`: for every risk decision."""
    story = Story(asset)
    for step in steps:
        story.play(step)
    for e in story.store.finding_events:
        if e["reason"] in RISK_REASONS:
            e["rationale"].update(more or {})
    for run_id, run in story.store.runs.items():
        end = noon(today) - timedelta(days=len(story.store.runs) - run_id, hours=4)
        run.update(status="ok", window_end=end)
    facts = evidence.finding_facts(
        story.store, story.inventory, CVE, asset, noon(today)
    )
    assert facts is not None
    snapshot = ledger_of(story.store.finding_events)
    return replace(
        facts,
        database="made_up_estate",
        ledger=snapshot,
        triggers_off=[],
        rights=(LOGIN, []),
        signatures=signed(snapshot),
    )
