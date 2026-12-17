# PROJ-7 Design: Current-finding state (reconcile, finding events, host hash, backlog fix)

**Spec:** [spec.md](spec.md)

The agent learns which pairs are still open. One new table records retirements and reopenings,
one SQL function answers "what is open as of T", and a new deterministic step at the start of each
daily run keeps that answer in step with the inventory. No change to priorities, guard, prompts,
routing thresholds or caps.

## A) Component structure

```
db/migrations/
└── 005_finding_state.sql         NEW  cve.finding_events (append-only), cve.findings_as_of(as_of),
                                       view cve.current_findings, grants for the agent role

agents/cve_triage/src/cve_triage/
├── reconcile.py                  NEW  the reconcile rules (one place), the plan for a run,
│                                      the events for the merge step, the dry-run CLI
├── triage.py                     daily run: reconcile → fetch_nvd → normalize → match_inventory
│                                      → merge (writes events) → persist → select → …
│                                      backlog pass: walks the backlog, retires dead pairs, fills the cap
├── assess.py                     fingerprint gains "host" (hash of the host facts); select compares
│                                      it (legacy fingerprints without it count as equal); stat host_changed
├── db.py                         Store gains findings_for_reconcile, cve_records, save_finding_events;
│                                      latest_fingerprints / deferred_backlog read the current state;
│                                      least-privilege check covers finding_events and both triggers
├── matcher.py                    Inventory remembers the sha256 of the file it was loaded from
├── digest.py                     run digest: one "Current state" line when a reconcile count is non-zero
└── weekly.py                     "Open now" = current state, stale column, retired/reopened line

agents/cve_triage/tests/
├── test_reconcile.py             NEW  all offline reconcile / fingerprint / backlog / dry-run cases
│                                      + Postgres cases (grants, trigger, findings_as_of, backlog, weekly)
└── existing tests                updated only where the summary/fingerprint shape grew

docs/cve-triage/current-state.md  NEW  what "open" means, the rules table, events, dry run, the limit
docs/cve-triage/checkpoint-b.md   one sentence: fingerprint includes the host hash
docs/cve-triage/scheduling.md     apply command for 005
README.md                         migrations table row + apply loop 002 → 005
GLOSSARY.md                       current finding, retired (finding), open finding updated
```

## B) Data model

**`cve.finding_events`** (new, append-only like `cve.analyses`): one row per state change of a pair.
Run id, CVE id, host id, event (`retired` / `reopened`), reason (`host_removed`, `not_affected`,
`needs_review`, `affected_again`), a small detail object (matcher result per CPE, which path found
it, the inventory file hash) and the time it was written. The agent may only read and append; a
row trigger blocks UPDATE/DELETE and a statement trigger blocks TRUNCATE, even for the owner.

**Status of a pair** (computed, not stored): take the latest analysis and the latest event before
the cut-off time. The pair is *retired* only if that latest event is `retired` and newer than the
latest analysis; otherwise it is *open*. So a later analysis always reopens a pair, and a `reopened`
event does too. "Newer" = written by a later run (run ids are issued in order; inside a run the
events are written before the analyses).

**`cve.findings_as_of(T)`** returns one row per pair with the latest analysis columns the weekly
digest reads today, plus `analysis_id`, `deferred`, `status`, `retired_at`, `retire_reason`.
**`cve.current_findings`** is that function at the current wall-clock time.

The in-memory test store models the same rules, using insertion order instead of timestamps.

## C) Tech decisions

- **Reconcile plans first, writes later.** The first node only reads (pairs, then CVE records in
  batches of 200) and decides. Writing happens in a new *merge* node after the NVD window is matched
  and before `persist`/`select`, in one transaction. The merge node runs even when the NVD window
  has no matches, so a quiet day still records retirements.
- **NVD wins.** If a CVE is in today's NVD window, reconcile's own matches for that CVE are dropped
  and the NVD matches are used. A planned retirement is dropped if the pair is affected in the
  combined matches.
- **Only the merge step writes `reopened`.** Any pair that is retired and affected in the combined
  matches (from the stored record or from the NVD window) gets exactly one `reopened` event.
- **"Assessed as new" via the event.** `latest_fingerprints` returns no fingerprint when an event
  is newer than the pair's latest analysis. After the merge step a reopened pair has such an event,
  so `select` treats it as new; once its new analysis is stored the fingerprint is used again.
- **Host hash without a deploy wave.** The fingerprint gets `host` = first 16 hex chars of sha256 over
  the canonical JSON of the host facts. A previous fingerprint without `host` is treated as equal on
  that field, so nothing is re-assessed on deploy. Reconcile only flags host changes for fingerprints
  that have the key.
- **Graph state stays small.** Reconcile keeps decisions (CVE id, host id, reason, small detail), the
  match rows and the normalised CVE for pairs that go to `select` (re-assessed and reopened only).
  Raw NVD JSON never enters the state; reconciled CVEs are not re-saved to `cve.cves`.
- **One rule function** classifies "no longer affected" (host removed → `host_removed`; matcher
  `needs_review` for the pair → `needs_review`; otherwise `not_affected`). Reconcile and the backlog
  pass both use it.
- **Backlog pass:** `deferred_backlog` reads open deferred pairs from the current state, in the same
  order. The pass walks it in order, retires dead pairs (events written in one transaction) and stops
  when it has `deferred_cap` affected pairs. Summary `backlog` gains `retired`.
- **Order by run, cut off by time:** "event newer than the latest analysis" compares run ids, which
  stays correct inside one transaction (where `now()` is constant). The `as_of` cut-off uses
  `created_at`; the view uses the wall-clock time so rows written earlier in the same transaction
  count.
- **Append-only error message:** `cve.block_mutation()` now names the table it protects; for
  `cve.analyses` the text is unchanged.
- **Least privilege:** `finding_events` joins the append-only set (UPDATE refused); the check looks
  for `analyses_append_only` and `finding_events_append_only`, each present and enabled. The agent
  cannot start against a database without migration 005 (documented in the apply steps).
- **Dry run:** `python -m cve_triage.reconcile --dry-run` refuses without the flag (exit 2, before
  any connection), otherwise does the same credential and privilege checks as triage, plans, prints
  JSON (counts + one entry per pair) and writes nothing. `main(argv, store=…)` is the test seam.
- **Weekly:** "Open now" = open rows of `findings_as_of(week_end)`, no age cutoff. Stale = open and
  latest analysis older than `WEEKLY_OPEN_DAYS`. Backlog start/end = open deferred rows at week start
  and end. Retired/reopened counts come from `cve.finding_events` within the week.

## D) Dependencies

None new.

## E) Backend needed?

Yes, existing Postgres: one migration (005), applied by hand as the owner after merge. CI applies it
automatically through its migration loop.

## Decision Log

| Decision | Alternative | Trade-off |
|---|---|---|
| Plan in the first node, write in the merge node | write retirements in the reconcile node | one transaction per run and NVD-wins can drop a retirement; costs one extra node |
| "Event newer than latest analysis → no fingerprint" | separate lookup of reopened pairs in `select` | one rule in the store, also covers a run that failed after writing the event (2026-12-17) |
| "Newer" = later run id | compare `created_at` | timestamps tie inside one transaction (`now()`); run ids never tie between an event and an analysis of the same pair that could conflict (2026-12-17) |
| View at `clock_timestamp()` | `now()` | rows written earlier in the current transaction count; outside a transaction identical (2026-12-17) |
| Not re-saving reconciled CVEs | carry raw JSON through the graph | keeps raw JSON out of state (768 MiB limit); the stored record is unchanged anyway (2026-12-17) |
| Statement trigger against TRUNCATE in addition to the grant | grant only, like `cve.analyses` | spec asks for grant *and* trigger for UPDATE, DELETE and TRUNCATE (2026-12-17) |

## Umsetzung

Built as planned, with these points settled during the build:

- **Run order instead of timestamps** for "event newer than analysis" (SQL function, `latest_fingerprints`,
  `MemoryStore`), see the decision log. Event `created_at` stays `now()`.
- **`host_changed` in the run summary** counts every pair reconcile found with changed host facts, also
  when the NVD window brings the same CVE (the NVD match is then used and `select` still re-assesses it
  once). Otherwise the digest line would say 0 on a day a host change was acted on.
- **Least-privilege check** runs one trigger query per append-only table (analyses, finding_events), so
  the error names the missing trigger.
- **Dry run** checks the agent credentials before loading the inventory (same order as the triage job).
- **`.env.example`**: the comment on `WEEKLY_OPEN_DAYS` now describes the stale threshold (it described
  the old cutoff).
- Existing tests changed only where the shape grew: `host_changed` in assessment stats, `retired` in the
  backlog summary, `host` in the stored fingerprint, `finding_events` in the fake privilege catalogue.
