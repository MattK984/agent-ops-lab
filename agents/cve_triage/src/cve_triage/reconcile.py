"""Reconcile: keep the current-finding state in step with the inventory (Q-2.3-06, PROJ-7).

Deterministic, no NVD call, no model call. First node of every daily run (also TRIAGE_LLM=off);
not part of the backlog pass. Every known pair (a CVE x host with at least one analysis), open
and retired, is re-matched against the inventory the run loaded, using the CVE record stored
in cve.cves (read in batches of BATCH ids, never kept in graph state):

    current   re-match                                   effect
    open      host not in the inventory                  retired, reason host_removed
    open      no `affected` result for the pair          retired, reason not_affected
                                                         (needs_review if the matcher still says so)
    open      affected, host hash differs from the       pair goes to `select` (re-assessed)
              newest fingerprint's "host"
    open      affected, in KEV, but the newest       pair goes to `select` (re-assessed,
              analysis is below P1 (PROJ-12)           every result for a KEV pair is P1)
    open      affected, but a CPE name in the newest     pair goes to `select` (re-assessed once)
              analysis is no longer in the host's
              inventory entry (PROJ-22)
    retired   affected again                             reopened, reason affected_again;
                                                         pair goes to `select` as new
    anything else                                        nothing

Two steps, so a run writes its events once, in one transaction, before persist/select:

1. `plan` (graph node `reconcile`, before fetch_nvd) only reads and decides.
2. `merge` (graph node `merge`, after match_inventory; runs even when the NVD window has no
   matches) combines reconcile's matches with the NVD window's: a CVE in the NVD window is taken
   from there (newer data wins) and a planned retirement is dropped if the pair is affected in
   the combined matches. **This is the one place that writes `reopened` events:** every pair
   that is retired and affected in the combined matches (from the stored record or from the NVD
   window) gets exactly one. The store then returns no previous fingerprint for it, so `select`
   assesses it as new.

Dry run (writes nothing: no run row, no events, no analyses):

    python -m cve_triage.reconcile --dry-run    # JSON report; without --dry-run it refuses

Documented limit: an inventory *addition* does not re-scan older CVEs; only CVEs that already
have a pair are re-matched. See docs/cve-triage/current-state.md.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from cve_triage.assess import host_facts, host_hash, software_gone
from cve_triage.db import Store
from cve_triage.matcher import AFFECTED, NEEDS_REVIEW, Inventory, MatchResult, match_cve
from cve_triage.normalize import NormalizedCve, normalize

BATCH = 200  # CVE ids per cve.cves read
RETIRED, REOPENED = "retired", "reopened"
HOST_REMOVED, NOT_AFFECTED, AFFECTED_AGAIN = (
    "host_removed",
    "not_affected",
    "affected_again",
)
RETIRE_REASONS = (HOST_REMOVED, NOT_AFFECTED, NEEDS_REVIEW)

Key = tuple[str, str]


def no_longer_affected(results: list[MatchResult], host_known: bool) -> str | None:
    """Why a pair is no longer affected (a retire reason), or None if it still is.

    `results`: the matcher's results for this CVE on this host. Shared with the backlog pass."""
    if not host_known:
        return HOST_REMOVED
    if any(r.result == AFFECTED for r in results):
        return None
    if any(r.result == NEEDS_REVIEW for r in results):
        return NEEDS_REVIEW
    return NOT_AFFECTED


def retire_event(
    cve_id: str,
    host_id: str,
    reason: str,
    results: list[MatchResult],
    inventory: Inventory,
    source: str = "reconcile",
) -> dict[str, Any]:
    """`source`: whose CVE record the decision rests on (reconcile = stored, nvd = today's
    window, backlog = the backlog pass)."""
    return {
        "cve_id": cve_id,
        "host_id": host_id,
        "event": RETIRED,
        "reason": reason,
        "detail": {
            "source": source,
            "matcher": [
                {"cpe": r.cpe, "result": r.result, "detail": r.detail} for r in results
            ],
            "inventory_sha256": inventory.sha256,
        },
    }


@dataclass
class Plan:
    """What reconcile decided at the start of a run (small: no raw CVE JSON)."""

    checked: int = 0
    retire: list[dict[str, Any]] = field(default_factory=list)  # retired events
    reopen: list[Key] = field(
        default_factory=list
    )  # retired, affected by stored record
    reassess: list[Key] = field(default_factory=list)  # open, host facts changed
    kev_restore: list[Key] = field(
        default_factory=list
    )  # open, in KEV, newest analysis below P1
    software_changed: list[Key] = field(
        default_factory=list
    )  # open, software changed, in none of the two lists above
    # every open pair whose software (and not its host facts) changed, also one planned for
    # retirement: today's NVD data may keep it open
    software_gone: set[Key] = field(default_factory=set)
    resume: list[Key] = field(
        default_factory=list
    )  # reopened earlier, not assessed since
    retired_keys: set[Key] = field(default_factory=set)  # every currently retired pair
    open_keys: set[Key] = field(default_factory=set)  # every currently open pair
    matches: list[MatchResult] = field(
        default_factory=list
    )  # for the lists above but retire
    cves: dict[str, NormalizedCve] = field(default_factory=dict)  # for those matches


def plan(store: Store, inventory: Inventory, batch_size: int = BATCH) -> Plan:
    """Steps 1-2: load every pair, re-match it against `inventory`, decide. Reads only."""
    hosts = {h.id: h for h in inventory.hosts}
    by_cve: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for p in store.findings_for_reconcile():
        by_cve[p["cve_id"]].append(p)
    out = Plan(checked=sum(len(v) for v in by_cve.values()))
    ids = sorted(by_cve)
    for i in range(0, len(ids), batch_size):
        chunk = ids[i : i + batch_size]
        raws = store.cve_records(chunk)
        for cve_id in chunk:
            raw = raws.pop(cve_id, None)
            if raw is None:  # cannot happen (FK), but never guess
                continue
            n = normalize(raw)
            per_host: dict[str, list[MatchResult]] = defaultdict(list)
            for m in match_cve(n, inventory):
                per_host[m.host_id].append(m)
            for p in by_cve[cve_id]:
                key: Key = (cve_id, p["host_id"])
                results = per_host.get(p["host_id"], [])
                reason = no_longer_affected(results, p["host_id"] in hosts)
                affected = [r for r in results if r.result == AFFECTED]
                if p["status"] == RETIRED:
                    out.retired_keys.add(key)
                    if reason is None:
                        out.reopen.append(key)
                        out.matches += affected
                        out.cves[cve_id] = n
                    continue
                out.open_keys.add(key)
                host = hosts.get(p["host_id"])
                fp = p.get("fingerprint") or {}
                host_changed = (
                    host is not None
                    and "host" in fp
                    and fp["host"] != host_hash(host_facts(host.meta))
                )
                if (
                    host
                    and not host_changed
                    and not p.get("pending")
                    and software_gone(p["cpes"], host)
                ):
                    out.software_gone.add(key)
                if reason is not None:
                    out.retire.append(
                        retire_event(cve_id, p["host_id"], reason, results, inventory)
                    )
                elif p.get("pending"):
                    # reopened by an earlier run that failed before assessing it: assess it now
                    # (the store has no fingerprint for it, so select treats it as new)
                    out.resume.append(key)
                    out.matches += affected
                    out.cves[cve_id] = n
                else:
                    if host_changed:
                        out.reassess.append(key)
                    elif p["kev_below_p1"]:
                        out.kev_restore.append(key)
                    elif key in out.software_gone:
                        out.software_changed.append(key)
                    else:
                        continue
                    out.matches += affected
                    out.cves[cve_id] = n
    return out


@dataclass
class Merged:
    matches: list[MatchResult]
    normalized: list[NormalizedCve]
    events: list[dict[str, Any]]
    counts: dict[str, Any]
    # affected pairs to assess again because their software changed (same fingerprint)
    software_changed: list[Key]


def empty_counts(checked: int = 0) -> dict[str, Any]:
    return {
        "checked": checked,
        "retired": {r: 0 for r in RETIRE_REASONS},
        "reopened": 0,
        "host_changed": 0,
        "kev_restored": 0,
        "software_changed": 0,
    }


def merge(
    p: Plan,
    nvd_matches: list[MatchResult],
    nvd_normalized: list[NormalizedCve],
    inventory: Inventory,
) -> Merged:
    """Step 4-5: combine reconcile's matches with the NVD window's and build the run's events.

    A CVE in the NVD window is handled once, from the NVD data: an open pair of that CVE that the
    NVD data no longer shows as affected is retired now (reason from the NVD match), and a planned
    retirement is dropped if the NVD data shows the pair affected. Every pair that is retired and
    affected in the combined matches gets one `reopened` event (whichever path found it)."""
    nvd_ids = {n.cve_id for n in nvd_normalized}
    hosts = {h.id for h in inventory.hosts}
    nvd_results: dict[Key, list[MatchResult]] = defaultdict(list)
    for m in nvd_matches:
        nvd_results[(m.cve_id, m.host_id)].append(m)
    own = [m for m in p.matches if m.cve_id not in nvd_ids]
    matches = list(nvd_matches) + own
    normalized = list(nvd_normalized) + [
        p.cves[c] for c in sorted({m.cve_id for m in own})
    ]
    cpes: dict[Key, list[str]] = defaultdict(list)
    for m in matches:
        if m.result == AFFECTED:
            cpes[(m.cve_id, m.host_id)].append(m.cpe)
    retire = [e for e in p.retire if e["cve_id"] not in nvd_ids]
    for c, h in sorted(k for k in p.open_keys if k[0] in nvd_ids and k not in cpes):
        results = nvd_results.get((c, h), [])
        reason = no_longer_affected(results, h in hosts) or NOT_AFFECTED
        retire.append(retire_event(c, h, reason, results, inventory, source="nvd"))
    reopen = sorted(k for k in cpes if k in p.retired_keys)
    events = retire + [
        {
            "cve_id": c,
            "host_id": h,
            "event": REOPENED,
            "reason": AFFECTED_AGAIN,
            "detail": {
                "source": "nvd" if c in nvd_ids else "reconcile",
                "matcher": [{"cpe": cpe, "result": AFFECTED} for cpe in cpes[(c, h)]],
                "inventory_sha256": inventory.sha256,
            },
        }
        for c, h in reopen
    ]
    counts = empty_counts(p.checked)
    for e in retire:
        counts["retired"][e["reason"]] += 1
    counts["reopened"] = len(reopen)
    # every pair whose host facts changed, also when the NVD window brings its CVE (then the NVD
    # match is used, and select still sees the new host hash)
    counts["host_changed"] = len(p.reassess)
    counts["kev_restored"] = len(p.kev_restore)
    # looked up in the combined matches, so the NVD window neither hides nor invents a change.
    # A pair below P1 in KEV is assessed for that reason too and counts only as kev_restored.
    software = sorted(k for k in p.software_gone if k in cpes)
    counts["software_changed"] = len(set(software) - set(p.kev_restore))
    return Merged(matches, normalized, events, counts, software)


def any_change(counts: dict[str, Any]) -> bool:
    """True if reconcile changed anything (the run digest shows its line only then). The digest does
    not show `software_changed`, so that count is left out here too."""
    return bool(
        sum(counts.get("retired", {}).values())
        or counts.get("reopened")
        or counts.get("host_changed")
        or counts.get("kev_restored")
    )


# ------------------------------------------------- one database per estate (PROJ-11)

MAX_NAMED_HOSTS = 5


def foreign_estate(store: Store, inventory: Inventory) -> str | None:
    """Why this database is not the one of `inventory`, or None. It belongs to another estate when it
    has open pairs and none of their hosts is in the inventory: reconcile would retire them all."""
    open_hosts = sorted(
        {p["host_id"] for p in store.findings_for_reconcile() if p["status"] != RETIRED}
    )
    if not open_hosts or {h.id for h in inventory.hosts} & set(open_hosts):
        return None
    named = open_hosts[:MAX_NAMED_HOSTS]
    more = ["…"] if len(open_hosts) > len(named) else []
    return (
        f"this database belongs to another estate (hosts: {', '.join(named + more)}); "
        "set CVE_DB"
    )


# ---------------------------------------------------------------- dry run


def report(p: Plan) -> dict[str, Any]:
    """The dry-run JSON: counts plus one entry per pair that would change."""
    counts = empty_counts(p.checked)
    for e in p.retire:
        counts["retired"][e["reason"]] += 1
    counts["reopened"] = len(p.reopen)
    counts["host_changed"] = len(p.reassess)
    counts["kev_restored"] = len(p.kev_restore)
    counts["software_changed"] = len(p.software_changed)
    pairs = (
        [
            {
                "action": "retire",
                "cve_id": e["cve_id"],
                "host_id": e["host_id"],
                "reason": e["reason"],
            }
            for e in p.retire
        ]
        + [
            {"action": "reopen", "cve_id": c, "host_id": h, "reason": AFFECTED_AGAIN}
            for c, h in p.reopen
        ]
        + [
            {"action": "reassess", "cve_id": c, "host_id": h, "reason": "host_changed"}
            for c, h in p.reassess
        ]
        + [
            {"action": "reassess", "cve_id": c, "host_id": h, "reason": "kev_below_p1"}
            for c, h in p.kev_restore
        ]
        + [
            {
                "action": "reassess",
                "cve_id": c,
                "host_id": h,
                "reason": "software_changed",
            }
            for c, h in p.software_changed
        ]
        + [
            {
                "action": "reassess",
                "cve_id": c,
                "host_id": h,
                "reason": "reopened_not_assessed",
            }
            for c, h in p.resume
        ]
    )
    return {"dry_run": True, **counts, "pairs": pairs}


def main(
    argv: list[str] | None = None,
    store: Store | None = None,
    inventory: Inventory | None = None,
) -> int:
    """`python -m cve_triage.reconcile --dry-run`. Events are only ever written by a daily run,
    so without --dry-run this refuses (exit 2) before reading anything."""
    ap = argparse.ArgumentParser(
        prog="python -m cve_triage.reconcile",
        description="Show what reconcile would retire, reopen or re-assess. Writes nothing.",
    )
    ap.add_argument(
        "--dry-run", action="store_true", help="required: report only, no writes"
    )
    args = ap.parse_args(argv)
    if not args.dry_run:
        print(
            "refusing to run: reconcile writes events only as part of the daily run "
            "(python -m cve_triage.triage); use --dry-run to see what it would do",
            file=sys.stderr,
        )
        return 2
    if store is None:  # same checks as the triage job, before anything else
        from cve_triage.db import require_agent_credentials

        require_agent_credentials()
    if inventory is None:
        from cve_triage.triage import DEFAULT_INVENTORY

        inventory = Inventory.load(os.getenv("CVE_INVENTORY") or DEFAULT_INVENTORY)
    close = None
    if store is None:
        from cve_triage.db import PostgresStore, require_least_privilege

        pg = PostgresStore()
        close = pg.close
        try:
            require_least_privilege(pg.conn)
        except SystemExit:
            pg.close()
            raise
        store = pg
    try:
        foreign = foreign_estate(store, inventory)
        if foreign:  # stderr: stdout stays valid JSON
            print(f"warning: {foreign}", file=sys.stderr)
        result = report(plan(store, inventory))
    finally:
        if close is not None:
            close()
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
