# PROJ-7: Current-finding state: reconcile, finding events, host facts in the fingerprint, backlog fix (Q-2.3-06)
Source: issue #20 (written with /grill-with-docs + /to-spec)

## Problem Statement

The CVE triage agent knows only "the latest analysis per pair". That leaves the operator with a picture of the bank estate that drifts away from reality:

1. **Host changes never cause a re-assessment.** Whether a pair is assessed again depends on a fingerprint of only the match result, CVSS and KEV. If a host's zone, criticality or compensating controls change in the inventory, its open findings keep their old priority.
2. **Nothing records that a pair is no longer affected.** When a host is removed, or its software version moves past the fix, the old analysis just stays the latest one. `cve.analyses` is append-only and every row needs a P1–P4 priority, so "no longer affected" cannot be written there.
3. **The backlog pass wastes its cap.** It takes the first `deferred_cap` pairs of the deferred backlog and only then re-matches them. Pairs that no longer match are skipped, but they stay at the top of the backlog and use the same cap slots on every run, so the pairs behind them are never assessed.
4. **The weekly digest's "Open now" is not the current state.** It means "latest analysis from the last 30 days". A pair still affected but not re-assessed for 31 days drops out; a pair no longer affected stays in. The read-only dashboard planned for cycle 2.4 needs the same "current" answer.

## Solution

A **current-finding state** for the agent:

- A deterministic **reconcile** step at the start of every daily run (no NVD call, no model call) re-matches every known pair against the inventory the run loaded. It retires pairs that are no longer affected, reopens retired pairs that are affected again, and sends pairs whose host facts changed to be re-assessed.
- An append-only event table, `cve.finding_events`, records `retired` and `reopened` events with their reason.
- One SQL definition of "current findings" (`cve.findings_as_of(as_of)` and the view `cve.current_findings`) that the weekly digest, the deferred backlog and later the dashboard all read.
- The host facts become part of the assessment fingerprint, without a one-time wave of re-assessments on deploy.
- The backlog pass retires dead pairs as it walks the backlog and fills its cap from the pairs behind them.
- A dry run (`python -m cve_triage.reconcile --dry-run`) shows what reconcile would do, without writing anything.

No model behaviour changes. No change to the priority rules, the guard, prompts, routing thresholds or caps.

## User Stories

1. As the operator, I want a pair whose host was removed from the inventory to stop counting as an open finding, so that I do not chase vulnerabilities on machines that no longer exist.
2. As the operator, I want a pair whose host's software moved past the fix to stop counting as an open finding, so that the open list reflects what is still vulnerable.
3. As the operator, I want a pair that now comes back from the matcher as `needs_review` instead of `affected` to be retired with reason `needs_review`, so that I can tell "fixed" apart from "matcher no longer sure".
4. As the operator, I want a retired pair that becomes affected again to be reopened and assessed as new, so that a rollback or re-deployed old version is not missed.
5. As the operator, I want a change to a host's zone, criticality or compensating controls to re-assess its open findings, so that priorities follow the host's real exposure.
6. As the operator, I want a host-fact change to re-assess each affected pair only once, so that the next run does not repeat the same model calls.
7. As the operator, I want an unchanged inventory to cause zero events and zero re-assessments, so that reconcile is invisible on a normal day.
8. As the maintainer, I want deploying this change to cause no wave of re-assessments for existing pairs, so that the first run after the deploy costs what a normal run costs.
9. As the maintainer, I want pairs re-assessed because of a host change to go through the normal route and cap logic, so that cost limits still hold.
10. As the operator, I want the run digest to show one line with the reconcile counts when any of them is non-zero, so that I see what changed in the estate without opening the database.
11. As the operator, I want that line hidden when all counts are zero, so that a quiet day stays a short digest.
12. As the operator, I want the P1 alert unchanged, so that my alerting behaviour does not shift because of a bookkeeping feature.
13. As the maintainer, I want reconcile to run on every daily run, including runs with `TRIAGE_LLM=off`, so that the current state stays correct even when the model is switched off.
14. As the maintainer, I want reconcile to make no NVD call and no model call, so that it adds no external dependency and no cost.
15. As the maintainer, I want reconcile to read CVE records in batches and keep no raw JSON in graph state, so that the job stays inside the container's 768 MiB memory limit.
16. As the maintainer, I want all events of one run written in one transaction, tagged with the run's id, before `select`, so that a failed run leaves no half-written state.
17. As the maintainer, I want a pair present both in reconcile's result and in the NVD window handled once, with the NVD match winning, so that the newer CVE data is the one assessed.
18. As the maintainer, I want a retired pair that shows up affected in the NVD window to be treated as new and get a `reopened` event, so that it does not depend on which path found it.
19. As an auditor, I want retired and reopened events stored append-only, with the run, reason and matcher detail, so that every change to the current state can be traced back.
20. As an auditor, I want the agent role unable to UPDATE, DELETE or TRUNCATE `cve.finding_events`, by grant and by trigger, so that the event history cannot be rewritten by the agent.
21. As an auditor, I want the agent's least-privilege check to refuse to start if the agent role could UPDATE or DELETE `cve.finding_events`, so that a wrong grant is caught before any work.
22. As the maintainer, I want the least-privilege check to still pass for `cve_agent` and still refuse the owner after migration 005, so that the existing safety net keeps working.
23. As the maintainer, I want one SQL function that answers "what are the findings as of time T", so that the digest, the backlog and the dashboard cannot disagree about what is open.
24. As the maintainer, I want a later analysis of a pair to override an older `retired` event, so that a pair re-assessed after retirement counts as open again.
25. As the maintainer, I want the backlog pass to retire pairs that are no longer affected and keep walking until it has `deferred_cap` affected pairs, so that dead pairs no longer block the cap.
26. As the maintainer, I want a pair retired by the backlog pass to not come back on the next pass, so that the backlog shrinks for real.
27. As the maintainer, I want the backlog pass summary to report how many pairs it retired, so that I can see the cleanup happen.
28. As the maintainer, I want the deferred backlog to contain only open deferred pairs, in the same order as today (KEV, CVSS, oldest), so that nothing else about the pass changes.
29. As the operator, I want the weekly digest's "Open now" to be the current state with no age cutoff, so that it lists every open finding.
30. As the operator, I want open findings whose latest analysis is older than `WEEKLY_OPEN_DAYS` counted as stale, in the open table and in the caption, so that I know which findings have not been looked at in a while.
31. As the operator, I want the weekly digest to show how many pairs were retired and reopened in the week, so that I see the estate's movement.
32. As the operator, I want the weekly backlog start and end counts computed with the same definition as "Open now" (open only), so that the numbers add up.
33. As the maintainer, I want a dry run that prints a JSON report of what reconcile would retire, reopen or re-assess, so that I can check an inventory change before the next scheduled run.
34. As the maintainer, I want the dry run to write nothing (no run row, no events, no analyses), so that trying it on the live database is safe.
35. As the maintainer, I want the dry run to connect as the agent with the same credential checks as triage, so that it never runs with owner rights.
36. As the maintainer, I want the reconcile module to refuse to run without `--dry-run`, so that events are only ever written as part of a daily run.
37. As the maintainer, I want migration 005 written like 004 (header, one apply command, idempotent), and picked up by CI without a workflow change, so that the CI schema stays in step.
38. As a reader of the repo, I want a doc that explains current findings, the reconcile rules, the events, the dry run and the known limit, so that I understand what "open" means without reading code.
39. As a reader of the repo, I want the glossary to define "current finding" and "retired (finding)" and the old "open finding" entry to match the new meaning, so that the terms in issues and code stay consistent.
40. As the maintainer, I want the documented limit stated plainly (inventory additions do not re-scan older CVEs), so that nobody assumes reconcile finds new exposure.
41. As a risk reviewer, I want the rules-arm regression test and the eval harness unchanged and green, so that this change provably does not move priorities.

## Implementation Decisions

### Terms (used throughout; add to GLOSSARY)

- **Pair** (as used here): a (CVE, host) with at least one row in `cve.analyses`.
- **Retired (finding)**: the pair's latest finding event is `retired` and was written after the pair's latest analysis. A retired pair is not a current finding.
- **Current finding** / open: every pair that is not retired.
- **Host facts**: the values of `assess.HOST_FIELDS` for a host, i.e. what the model sees.

The existing glossary entry **Open finding** ("latest analysis from the recent window; means assessed recently") is replaced by the new meaning (current finding, not retired). This is a deliberate change of a glossary term, not a silent drift; update the entry and its _Avoid_ line.

### Migration 005 (finding state)

Same style as 004: header comment with purpose and the one apply command, idempotent, applied by hand as the owner with `-v agent_user=...`. CI already loops over all migrations with that variable, so it is picked up with no workflow change.

- Table `cve.finding_events`: `id bigserial PK`; `run_id bigint NOT NULL` referencing `cve.runs(id)`; `cve_id text NOT NULL` referencing `cve.cves(cve_id)`; `host_id text NOT NULL`; `event text NOT NULL` in (`retired`, `reopened`); `reason text NOT NULL` in (`not_affected`, `needs_review`, `host_removed`, `affected_again`); `detail jsonb NOT NULL DEFAULT '{}'` (matcher result and detail, inventory file hash); `created_at timestamptz NOT NULL DEFAULT now()`. Index on `(cve_id, host_id, id)`.
- Append-only exactly like `cve.analyses`: trigger `finding_events_append_only` using the existing `cve.block_mutation()`. Agent role grants: `SELECT, INSERT` on the table and `USAGE` on its sequence only.
- Function `cve.findings_as_of(as_of timestamptz)`, `LANGUAGE sql STABLE`, security invoker. One row per pair, using only rows created before `as_of`: the latest analysis (the columns the weekly digest's latest-analysis query selects today, plus `analysis_id`), `deferred` (same rule as today: fingerprint `deferred` true or `model_error` set), and `status` (`open` | `retired`), `retired_at`, `retire_reason` taken from the latest event only if that event is `retired` and newer than the latest analysis.
- View `cve.current_findings` = the function at `now()`.
- Grants: `EXECUTE` on the function and `SELECT` on the view to the agent role.
- `require_least_privilege` adds `finding_events` to the append-only set (UPDATE refused) and checks the `finding_events_append_only` trigger is present and enabled, alongside the existing `analyses_append_only` check. It must still pass for `cve_agent` and refuse the owner.

### Fingerprint gains the host hash (assess module)

- `fingerprint(result, cve, host_facts)` adds `"host"`: the first 16 hex chars of sha256 over the canonical JSON (sorted keys, no whitespace) of the host facts.
- In `select_candidates`, a pair is **unchanged** if `result`, `cvss` and `kev` are equal **and** either the previous fingerprint has no `host` key (legacy rows) or the `host` values are equal. Deploying causes no one-time wave of re-assessments. A deferred previous fingerprint is still never equal.
- `select_candidates` stats gain `host_changed`: pairs selected only because the host hash changed.
- Re-assessed pairs go through the normal route and cap logic. Nothing else in routing changes.

### Reconcile (new module + first node of the daily run)

Deterministic; no NVD call, no model call. Runs first in every daily run (`source="nvd"`), including `TRIAGE_LLM=off`. Not part of the backlog pass.

1. Load every pair from `cve.findings_as_of(now())`, open **and** retired, with the stored raw CVE record. Read CVE records in batches (around 200 CVE ids per query); keep no raw JSON in graph state.
2. Re-match each CVE (`normalize` then `match_cve`) against the inventory the run loaded. Per pair:

| Current status | Re-match outcome | Effect |
|---|---|---|
| open | host not in inventory | event `retired`, reason `host_removed` |
| open | no `affected` match for the pair | event `retired`, reason `not_affected`, or `needs_review` if the matcher still produced a `needs_review` result for the pair |
| open | still `affected`, host hash differs from latest fingerprint's `host` (fingerprint has a `host` key) | pair added to the run's matches, so `select` re-assesses it |
| retired | `affected` again | event `reopened`, reason `affected_again`; pair added to the run's matches as new (no previous fingerprint) |
| anything else | | nothing |

3. Events are written in one transaction per run, with the run's `run_id`, in the merge step (see 4 and 5), before `persist`/`select`. The merge step runs even when the NVD window has no matches, so retirements are written on a quiet day.
4. Reconcile's matches and the NVD window's matches are combined before `persist`/`select`. A pair present in both is handled once; the NVD match wins (newer CVE data).
5. `latest_fingerprints` returns no fingerprint for a pair whose current status is retired, so a retired pair that shows up affected in the NVD window is assessed as new. **Decision: the reconcile module is the one place that writes `reopened` events.** Reconcile computes its decisions at the start of the run, but its events are written in the merge step (step 4), which runs after the NVD matches are known and before `persist`/`select`. There, any pair that is retired and `affected` in the combined matches (from the stored record or from the NVD window) gets exactly one `reopened` event. This also covers a pair that is affected only through newer NVD data. Document this in the reconcile module docstring and in `current-state.md`.
6. The run summary gains `reconcile: {checked, retired: {host_removed, not_affected, needs_review}, reopened, host_changed}`. The run digest shows one line with these counts only when any is non-zero. The P1 alert does not change.

**Dry run:** `python -m cve_triage.reconcile --dry-run` loads the inventory from `CVE_INVENTORY` (same default as triage), connects as the agent (same credential and least-privilege checks as triage), runs steps 1–2, and prints a JSON report: the counts plus one entry per pair that would be retired, reopened or re-assessed (cve, host, reason). It writes nothing (no run row, no events, no analyses) and exits 0. Without `--dry-run` it refuses to run and exits non-zero.

**Store protocol** gains the methods reconcile needs (e.g. `findings_for_reconcile`, a batched CVE-record read, `save_finding_events`), implemented in both `PostgresStore` and `MemoryStore`. `MemoryStore` must model findings-as-of with the same status rules as the SQL function.

### Backlog pass fix

- `deferred_backlog` reads from `cve.current_findings`: open and deferred only, same order as today (KEV first, then highest CVSS, then oldest). `MemoryStore` mirrors this.
- `load_deferred` walks the backlog in order, re-matches each pair, writes a `retired` event (same reasons as reconcile) for pairs no longer affected, and continues until it has `deferred_cap` affected pairs or the backlog is empty. The summary's `backlog` gains `retired`.

### Weekly digest

- "Open now" = `cve.findings_as_of(week_end)` with `status = 'open'`. No age cutoff.
- `WEEKLY_OPEN_DAYS` (default 30) keeps its name but now means the **stale** threshold: open findings whose latest analysis is older than that are counted as stale, in a new column of the open table and in the caption. Update its docstring and the docs.
- Backlog start and end counts use the same function (`as_of` week start and week end), open only.
- New line in "The week in numbers": retired and reopened this week, from `cve.finding_events`.
- Module docstring: "open" is now the current state, not "assessed recently".

### Docs

- New `docs/cve-triage/current-state.md`: what a current finding is, the reconcile rules (the table above), retired/reopened events, the dry run, the documented limit.
- `checkpoint-b.md`: one sentence that the fingerprint now includes the host hash, with a link.
- `scheduling.md`: the apply command for 005 next to the one for 004.
- `README.md`: a row for migration 005 in the migrations table; 005 added to the apply loop and its comment ("migrations 002 -> 005").
- `GLOSSARY.md`: "current finding", "retired (finding)", and the updated "open finding" entry.

**Documented limit (do not build):** an inventory *addition* (new host or new software) does not re-scan older CVEs. Only CVEs already in `cve.cves` with a pair are re-matched; a new product's older CVEs are found only through backfill (`TRIAGE_WINDOW_START`).

## Testing Decisions

**What makes a good test here:** drive the system through its public entry points and assert on what an operator or auditor would see (the run summary, the digest text, rows in the store, the dry-run JSON, exit codes, refused SQL), not on internal helper calls or graph state.

**Seams (existing ones preferred, highest available):**

1. **The daily run and backlog pass** — `triage.run(...)` with `MemoryStore`, a fixture inventory and a fake assessor, exactly as `test_checkpoint_b.py` and `test_deferred.py` do today. Inventory changes are made by running twice with a modified inventory. All reconcile, fingerprint and backlog behaviour is tested here; no separate unit seam on the reconcile internals is needed.
2. **The weekly digest** — `weekly.load` / `stats` / `render` / `caption`, as in `test_weekly.py` (offline on built rows, and against Postgres).
3. **The dry-run CLI** — the reconcile module's `main(argv)` entry point with an injected or `MemoryStore`-backed store, asserting the printed JSON, the exit code, and that the store saw zero writes. This is the only new seam.
4. **Postgres as `cve_agent`** — `TEST_DATABASE_URL`, as `test_postgres_store.py`, `test_deferred.py` and `test_weekly.py` do.

**Offline tests (new `tests/test_reconcile.py`, plus changes to existing tests where needed):**

- host removed → `retired` / `host_removed`
- version bumped past the fix → `retired` / `not_affected`
- zone / criticality / controls changed → re-assessed once, then unchanged on the next run
- unchanged inventory → 0 events, 0 re-assessments
- retired, then affected again: via reconcile and via the NVD window → `reopened` and assessed as new, exactly one `reopened` event
- legacy fingerprint without `host` → not re-assessed
- reconcile runs with no assessor (`TRIAGE_LLM=off` equivalent) and still writes events
- run digest shows the reconcile line only when a count is non-zero
- backlog pass: a no-longer-affected pair at the top of the backlog is retired and the cap is filled from the next pairs; it does not come back on the next pass; summary `backlog.retired` is correct
- weekly: retired pairs are not in "open", no age cutoff, stale count correct, retired/reopened line present
- dry run: report contents, and the store sees zero writes
- `--dry-run` missing → refuses, non-zero exit

**Postgres tests (as `cve_agent`, 001–005 applied, 0 skipped in CI):**

- `cve_agent` can INSERT and SELECT `cve.finding_events`; UPDATE and DELETE are refused (trigger and grant)
- `require_least_privilege` passes for `cve_agent`, refuses the owner
- `findings_as_of` status logic, including "retired event older than a newer analysis → open again" and the `as_of` cutoff
- `deferred_backlog` and the weekly digest read through the function

**Unchanged:** the rules-arm regression test and the eval harness stay green and are not edited.

## Out of Scope

- Any change to `priority.py` rules, the guard, prompts (`PROMPT_VERSION` stays `assess-v2`), routing thresholds or caps.
- Re-scanning history for inventory additions (documented limit).
- The P1 alert, `compose.yaml`, `ops/` scripts, `.factory/`, `ci/`, `.github/`, `pyproject.toml` dependencies, eval data.
- `bank-estate.yaml`.
- Applying migration 005 to any live database (done by the maintainer after merge).
- The cycle 2.4 dashboard itself (this only provides the view it will read).

## Further Notes

**Acceptance in the PR (factory checks):**

1. lint, typecheck and tests green; the Postgres tests green against a DB with 001–005 applied, 0 skipped (as CI does).
2. All tests listed above exist and pass; the rules-arm regression test is unchanged and green.
3. Docs changed as listed. Nothing outside the listed areas changed.

**After merge (maintainer, outside the factory):**

4. Migration 005 applied on the VPS as the owner; `\dp cve.finding_events` shows only SELECT/INSERT for the agent role.
5. Dry run with the unchanged inventory: 0 retired, 0 reopened, 0 host_changed.
6. Dry run with a modified copy of the inventory (one host removed, one host's zone changed): the report names exactly the removed host's pairs as `host_removed` and the other host's affected pairs as re-assessed; nothing is written (event and analysis counts unchanged).
7. The next scheduled daily run is `result=ok` with all `reconcile` counts 0 and no unexpected re-assessments.
8. The next weekly digest shows "Open now" as current state, with the stale count.

Source brief: Season 2 quest Q-2.3-06 (current-finding state).

