# Design: PROJ-28 Changes to old risk decisions become visible

**Spec:** [spec.md](spec.md) · **Issue:** #104

## A) Component structure

```
Database (migration 010)
+-- decision ledger: one record per risk decision, and per state event of such a finding
+-- one definition of what belongs in the ledger, used by the writer and the checker
+-- trigger on new finding events: writes the record in the same transaction
Command `python -m cve_triage.ledger verify [--json]`
+-- 1. Rights of the login, as every job checks them. A trigger of the ledger that is off is a fault here, no refusal
+-- 2. Is migration 010 there and readable?
+-- 3. Read ledger, events and triggers in one snapshot
+-- 4. The check itself: lists in, one line per fault out, no database
+-- 5. Text or JSON, exit code 0, 1 or 2
Existing tools
+-- acceptance status: a fact that was never stored fails its check (explain tool and weekly digest)
+-- decide accept: refuses an analysis without software names
```

## B) Data model

A ledger record has a number, the id of the event, the content of the event as one text, the time of recording, the hash
of the record before and its own hash. It is stored in the same database as the decision, append-only, and written only by
the trigger. The agent may read it, the risk owner not. Decisions that exist already are taken in once, when the
migration is applied to an empty ledger.

Nothing else is stored. A missing fact is not written into old decisions; only the answer changes.

## C) Technical decisions

- **The database writes, Python checks.** Two independent programs build the same hash, so one mistake can't hide in both.
- **The check is one function without a database.** Every message can be tested on short lists, and the command uses the
  same function.
- **A trigger counts as "on" only if it is the real one:** same function, same operations, no condition, switched on for
  normal sessions. A trigger of the same name that does nothing would otherwise look fine.
- **One rights check for all.** `verify` uses the start check of the jobs and only takes the two triggers it reports itself
  out of it. The jobs' check stays as it is.
- **Everything that could not be checked ends with exit 2 and one line,** also a lost connection. With `--json` that
  line is inside a JSON object, so a later job always gets JSON.

## D) Dependencies

None.

## E) Backend needed?

Yes: one migration and one read-only command. No new service, login, timer or setting.

## Decision Log

- **G9 is built word for word** | **Alternative:** also report a decision that was turned into an approval | **Trade-off:**
  such a change stays unnoticed while the event is outside the ledger's definition. The page about the ledger names it under
  Limits, a test shows it, and the pull request points to it (2026-12-30)
- **The rights check refuses when the protection of the analyses is off** | **Alternative:** report it as a ledger fault |
  **Trade-off:** that table is not part of the ledger, and its trigger is not in the spec's table (2026-12-30)
- **The restore test uses the real `pg_dump`** of the server's version | **Alternative:** copy the rows by hand |
  **Trade-off:** a test needs a matching program, on the path or in the database container (2026-12-30)

## Umsetzung

Built as planned. Two things came up on the way:

- The clean-up helper in the tests of the shared memory empties the ledger too now. It starts the event ids again at 1,
  and an old record with the same id would refuse the new event. No code of the shared memory changed.
- A trigger that is set to fire only on a replica counts as off for `verify`. The start check of the jobs does not see
  that, and stays as it is.
