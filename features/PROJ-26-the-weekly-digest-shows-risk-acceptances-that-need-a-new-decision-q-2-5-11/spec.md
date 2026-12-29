# PROJ-26: The weekly digest shows risk acceptances that need a new decision (Q-2.5-11)
Source: issue #94 (written with /grill-with-docs + /to-spec)

## Problem Statement

A person can accept the risk of an open finding until an end date. Whether that acceptance still holds is only computed when somebody asks the explain tool about that one pair. So an acceptance can end, or lose its basis because the flaw is now known to be exploited or the host has changed, and nobody hears of it. The finding stays open, and the only decision about it no longer counts.

## Solution

The weekly digest lists every open finding whose risk acceptance needs a new decision: no longer valid, ended, or ending within 14 days. Each row says until when it was accepted and what has changed. The Telegram message gets one line with the counts. The list comes back every Monday until a person has renewed or revoked the acceptance, or the case has settled itself. The digest only reads: it extends, revokes and writes no decision. In a week without such a case it looks exactly as it does today.

## User Stories

**Reading the digest**

1. As the operator, I want acceptances that are no longer valid in the Monday digest, so that I don't have to ask about each pair.
2. As the operator, I want acceptances that have ended listed, so that no finding stays open on an old decision.
3. As the operator, I want acceptances that end within 14 days listed, so that I can decide before they end.
4. As the operator, I want the most urgent state first, so that I start at the right place.
5. As the operator, I want to see what changed since the decision, so that I know why it no longer holds.
6. As the operator, I want an acceptance that ended and also lost its basis in one row with both facts, so that I don't count it twice.
7. As the operator, I want the priority of today next to each case, so that I can judge how urgent the decision is.
8. As the operator, I want the days since or until the end date in words, so that I don't have to calculate.
9. As the operator, I want one line with the counts in the Telegram message, so that I see it without opening the file.
10. As the operator, I want no line and no section in a week without a case, so that the digest stays short.
11. As the operator, I want the commands for renewing and revoking named below the table, so that I know the next step.
12. As the operator, I want deferred findings included, so that a pair that still waits for the model is not left out.

**Dealing with a case**

13. As a risk owner, I want a case repeated every Monday until it is handled, so that one missed message does no harm.
14. As a risk owner, I want a renewed or revoked acceptance to leave the list, so that the list shows only open work.
15. As a risk owner, I want a retired finding to leave the list, so that I don't decide about something that is gone.
16. As a risk owner, I want an approval of an analysis never to hide an acceptance, so that two kinds of decision are not mixed up.
17. As a risk owner, I want that no acceptance is ever extended or revoked automatically, so that the decision stays with a person.

**Checking**

18. As an auditor, I want the digest and the explain tool to use the same status logic, so that they never disagree about the same facts.
19. As an auditor, I want the counts stored with the digest, so that I can see later what was reported.
20. As an auditor, I want synthetic decisions marked, so that I don't take a demo for a real one.
21. As an auditor, I want a digest for an earlier date to use only decisions made before it, so that it can be repeated honestly.
22. As an auditor, I want the docs to say which facts are today's values, so that I read an older digest correctly.

**Running it**

23. As the maintainer, I want names and free text of decisions kept out of the digest and the message, so that they don't go to Telegram.
24. As the maintainer, I want no migration, role, timer or setting, so that rebuilding the image is the whole rollout.
25. As the maintainer, I want no model call, so that the digest stays free and repeatable.
26. As the maintainer, I want the existing counts of the digest unchanged, so that weeks stay comparable.
27. As the maintainer, I want to preview the section for any date without storing or sending, so that I can check it on the live database.
28. As a visitor of the repo, I want docs and glossary to match what the digest does, so that I can trust them.

## Implementation Decisions

"Why", "Decisions", "What to build", "Tests", "Out of scope", "Acceptance" and the appendix are the maintainer's brief, word for word; only the heading levels differ. Paths, names and numbers are given on purpose: they are part of the decision.

**Order of precedence:** the notes C1 to C8 and G1 to G8 in Further Notes, then the brief. **Read Further Notes before you start.** The notes come from a comparison of the brief with the code at `3689a01`.

### Why

A person can accept the risk of an open finding until an end date (PROJ-22). Whether that acceptance still holds is only computed by the explain tool, for one pair, when somebody asks. So an acceptance can end, or lose its basis, and nobody hears of it. `docs/cve-triage/decisions.md` names this under Limits.

After this job, the Monday digest lists every such acceptance, each week, until a person has dealt with it.

### Decisions

- **Three states are listed**, for **open** findings whose latest risk decision is an acceptance:

| State in the digest | Status of the explain tool | Extra condition |
|---|---|---|
| no longer valid | `invalidated` | none |
| ended | `expired` | none |
| ends in N days | `valid` | the end date is 0 to 14 days away, both included |

- **Not listed:** a valid acceptance with more than 14 days left, a revoked one, a retired finding, an approval of an analysis (`analysis_approved`).
- **Repeated every Monday until handled** (maintainer's choice). It goes away when the acceptance is renewed or revoked, when the finding is retired, or when the facts hold again. No memory of what was already sent.
- **One status logic.** `acceptance_status` in `explain.py` decides, with all its checks (KEV, CVSS, priority, host facts, reopened, control, software), not only the three the quest names. The digest must not have its own version of any check.
- **Nothing is changed.** No acceptance is extended, revoked or written. The digest only reads. No model call.
- **No line without a case.** In a week without cases the Markdown, the caption and the stored `stats` are exactly what they are today.
- **14 days is a constant** (`ENDS_SOON_DAYS`), not a setting. With one digest a week, a normal acceptance shows up twice before it ends.
- **No migration, no new role, no new timer, no new setting.** `cve_agent` may already read everything needed.

### What to build

#### 1. `explain.py`

Move the dictionary of today's facts that `explain()` hands to `acceptance_status` into one function, `facts_now(...)`. `explain()` and the digest both use it. The output of the explain tool does not change.

#### 2. `weekly.py`

- `acceptances(conn, d, inventory)`: returns the listed acceptances. `main()` calls it after `load()` and stores the result in `d["acceptances"]`. Keep it apart from `load()`, which has no inventory: without one, every host check would fail.
- **As of `week_end`,** like the rest of the digest: decisions, analyses and events created before `week_end`; "today" is the UTC date of `week_end`. The view `cve.current_decisions` knows no date, so read the latest risk decision per pair from `cve.finding_events`, with the same filter as the view (`risk_accepted`, `acceptance_revoked`) and the highest id.
  CVSS, KEV and the inventory are today's values, as everywhere in the digest. Say so in the docs.
- The state of the pair comes from the open rows that `load()` has already read, deferred ones included.
- **Section in the Markdown**, directly before `## Open now`:

```
## Risk acceptances to decide again · 4

| Host | CVE | Priority now | State | Valid until | What changed |
|---|---|---|---|---|---|
| pay-gw-01 | [CVE-2026-1002](…) | P1 | no longer valid | 2027-03-29 | KEV added (synthetic demo decision) |
| web-ob-01 | [CVE-2026-1001](…) | P1 | ended 3 days ago | 2026-12-26 | – (synthetic demo decision) |
| virt-vc-01 | [CVE-2026-1013](…) | P2 | ends today | 2026-12-29 | – (synthetic demo decision) |
| fw-edge-01 | [CVE-2026-1005](…) | P1 | ends in 14 days | 2027-01-12 | – (synthetic demo decision) |
```

  Below the table one sentence: `Renew with cve-decide accept, or end it with cve-decide revoke; see docs/cve-triage/decisions.md. Listed every week until then.`
- Order: no longer valid, ended, ends soon; inside each by end date, host, CVE.
- "What changed" uses the existing short texts of `CHECKS` (`KEV added`, `CVSS raised`, …), several separated by commas. An acceptance that ended **and** lost its basis is one row, state "ended", with the changes listed. The end date itself is never listed as a change.
- Singular and plural: `ended 1 day ago`, `ends in 1 day`, `ends today`.
- **No free text of the decision** (name, risk, options, control, note, reason) in the digest or the caption. The file goes to Telegram; the explain tool shows the rest.
- **One line in the Telegram caption**, after the "Deferred" line, only the parts that are not zero: `Risk acceptances: 1 no longer valid · 1 ended · 2 end soon`.
- **Stats:** key `acceptances` with the counts per state, only when there is a case (like `bundle`).

#### 3. Docs

- `docs/cve-triage/decisions.md`: a short section on the digest; the Limits line "No automatic expiry handling, no digest line, no alert" becomes "no automatic expiry handling and no alert of its own". The sentence that the weekly digest reads only `retired` and `reopened` is no longer right: the **counts** still do, the new section reads decisions.
- The same sentence in `docs/cve-triage/current-state.md`. Check `docs/cve-triage/trust.md` ("weekly counts"), it should still be true.
- `docs/cve-triage/scheduling.md` (contents of the weekly digest), `README.md` (what goes to Telegram), `GLOSSARY.md` (weekly digest; acceptance status is no longer computed only for the explain tool), the docstring and the last line of the digest if they list its sources.

## Testing Decisions

A good test here checks what a reader of the digest sees: the whole text, the caption and the stored counts, never how they were computed. There is no new seam. Offline tests use `render`, `caption` and `stats` on made-up data, as `test_weekly.py` does. Postgres tests use `load` and `acceptances` as `cve_agent` with decisions written as `cve_risk_owner`, as `test_decisions_pg.py` does, and compare with the output of `explain.main`. See G6 and G7 for two more cases and some traps.

### Tests

Failing test first. All data made up.

- Offline: rendering of all three states, order, singular and plural, both limits of the window (14 days listed, 15 not; ends today = still valid, ended yesterday = ended), caption with one, two and three states, caption within `MAX_CAPTION`.
- **Without a case:** Markdown, caption and stats are equal to those without the new code path, compared as whole texts.
- Postgres, as `cve_agent`, decisions written as `cve_risk_owner`: KEV added, CVSS raised, host facts changed, ended, ended and changed, ends soon, valid (not listed), revoked (not listed), renewed after it ended (not listed), retired pair (not listed), approval after an acceptance (does not hide it).
- For every listed pair, the explain tool with the same date gives the matching status.
- As of: with a `week_end` before the decision nothing is listed.
- The name and the risk text of the decision are in neither the Markdown nor the caption.
- `test_weekly_digest_ignores_decisions` stays green: `load()` and the counts do not change.

### Acceptance

In the pull request: CI green with no skipped Postgres test, and the rendered section with made-up cases for all three states.

After the merge, by the maintainer: image rebuilt; a read-only preview on the live database for three dates shows the synthetic acceptance on `fw-ot-01` (until 2027-03-27) as "ends in 12 days" (2027-03-15), "ended 2 days ago" (2027-03-29), and not at all today. The preview calls `load`, `acceptances` and `render` and neither stores nor sends anything.

## Out of Scope

- An alert on the day itself. A CVE that enters KEV becomes P1, and new P1s are already sent after the daily run.
- Dashboard, shared memory, document triage.
- Acceptances in the database of an estate that is not `CVE_DB`: the digest covers one estate, as today.
- Automatic renewal, retry or revocation. `.github/`, `.factory/`.

## Further Notes

### Where the brief and the code differ

**C1. The last line of the digest stays as it is.** The brief wants it changed if it lists the sources. It does list them, but a change would break "no line without a case". It already names `cve.finding_events`, where the decisions are. Update only the docstring of `weekly.py` ("Two parts" is then no longer right).

**C2. Two or three Mondays, not always two.** Both ends of the window count, so an acceptance that ends on a Monday is listed with 14, 7 and 0 days left. The constant stays 14 and the window stays as decided. The docs say "two or three times".

**C3. "When the facts hold again" is not true for every check.** KEV, CVSS, host facts, control and software are compared with today's value and can recover. "Priority raised" and "reopened after the decision" can't: `acceptance_status` looks for any later analysis with a higher priority and any later `reopened` event. Such a case stays until it is renewed or revoked, or the finding is retired. Don't change the check; say it in `decisions.md`.

**C4. The explain tool has no "as of".** `--today` moves only the expiry check; decisions, analyses and events are always read up to now. So digest and explain tool must agree only if nothing was written for the pair after `week_end`. Build the comparison test that way.

**C5. The new caption line also appears on the dashboard.** Its overview shows the caption of the last CVE message sent, and that can be the weekly digest. This is accepted. "Dashboard" under Out of scope means: no change to its code.

**C6. Renewing is not always possible at once.** `cve-decide accept` refuses a pair whose software changed after its latest analysis, or whose host is gone from the inventory. The sentence below the table stays as given. `decisions.md` says that the triage has to run first in these cases; `revoke` always works.

**C7. The Limits line in `decisions.md` is longer than quoted.** It goes on with "and no UI for decisions". Keep that part. The sentence in `trust.md` about the weekly counts was checked: it is about approvals and stays true, so that file needs no change.

**C8. The trial ran on Postgres 16, the repo and its CI use 17.** Nothing in the change is known to depend on it. The CI run counts.

### What the brief leaves open

**G1. Stats keys.** `acceptances` is `{"invalidated": n, "expired": n, "ends_soon": n}`, all three keys whenever the key exists.

**G2. Caption with a count of one.** `1 ends soon`, otherwise `N end soon`. The other two parts have no plural.

**G3. "(synthetic demo decision)"** follows the changes in the last column when `rationale.synthetic` is true. It is fixed text, the same as in the explain tool, and not free text of the decision. Without a change the cell starts with `–`.

**G4. Order of the changes** in one cell is the order in which `acceptance_status` returns its checks. One cause can give two changes: a removed control also changes the host facts.

**G5. No limit on the rows of the section.** Every case is listed.

**G6. Two more Postgres cases: priority raised and reopened.** The brief's list leaves them out, but only these two depend on the analyses and events that the digest reads with queries of its own.

**G7. Traps in the Postgres tests.**

- Rows written in one rolled-back transaction share one `created_at`, and `cve_risk_owner` can't set it. For the "as of" test, insert the analysis with an earlier `created_at` and put `week_end` between it and the decision, or the list is empty only because the finding isn't there yet. For "priority raised", the later analysis needs a `created_at` after the decision and before `week_end`.
- The helper `decision()` in `test_decisions_pg.py` stores a basis without `host_hash`, so each of its acceptances counts as no longer valid. Use `decide.main` or a complete basis.
- `CVE-2026-1002` is already in KEV in the shared fixtures. "KEV added" needs a decision made while the CVE was not in KEV.
- "Today" is the UTC date of `week_end`. Derive the dates in the tests from it, not from a second clock call, or they fail around midnight.

**G8. The name `facts_now`** is also a parameter of `acceptance_status`. Inside that function the parameter hides the new function, which is harmless. Rename the parameter if that reads better, but change nothing else there.

### Appendix: tried on 2026-12-29 with Postgres 16, all migrations, as `cve_agent`

A throwaway version of the change (about 100 lines) was run against five open pairs. The table above is its output. A case-free week left Markdown, caption and stats without any trace of the section. The explain tool gave the matching status for all four rows. A `week_end` one day before the decisions listed nothing. The existing suite passed unchanged with it, except for one login test that also fails without the change on that database, because it accepted every password.

