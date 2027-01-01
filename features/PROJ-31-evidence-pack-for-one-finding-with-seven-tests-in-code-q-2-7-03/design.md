# Design: PROJ-31 Evidence pack for one finding, with seven tests in code

**Spec:** [spec.md](spec.md) · **Issue:** #117

## A) Component structure

```
Host: ops/evidence-pack.sh CVE HOST [--at TIME] [--out FOLDER]
+-- 1. ops/ledger-check.sh --list DATABASE: are the signatures valid, and which number and hash does each one cover
+-- 2. Container, `cve_triage.evidence pack`: reads the database once, prints the evidence pack as JSON
|   +-- collect: everything in one read-only snapshot, each part on its own
|   +-- judge: the seven tests, one function without database, clock or environment
|   +-- build: eight sections, and a numbered list of evidence that every reason points to
+-- 3. Container, `cve_triage.evidence render`: turns that JSON into Markdown, without a database
+-- 4. Writes both files, or none, and never over an existing one
```

## B) Data model

Nothing new is stored in the database: no migration, no role, no table. The evidence pack is two files in
`.state/evidence-packs/` (private, outside git). The JSON is the evidence pack, the Markdown is made from it and names its hash.

A **reason** has a result of its own (passed, failed, missing or not applicable), one line of text and the evidence it rests
on. The result of a test is the worst one among its reasons. So a fault never hides a gap, and the list "What is missing" is
the same reasons again.

A piece of **evidence** has a number, a source, a time and a SHA-256. Where nothing was found or something could not be read, the
entry names the place that was searched and has no hash.

## C) Technical decisions

- **The existing definitions are split, not copied.** The rights check, the ledger check, the reading of the ledger and the explanation each get
  a part that returns a value. The old functions call that part and behave as before.
- **Each part is read behind its own savepoint.** A ledger that can't be read is a gap in the evidence pack, and the rest still goes on. A lost
  connection ends the command.
- **The judging step gets plain facts.** So the frozen decision cases and every rare state can be tested without a database.
- **The clock has one place,** the default of `--at`. Times are written in UTC by our code, not by the database session.
- **The Markdown trusts nothing in its JSON.** Every value is escaped. Evidence numbers are printed as code, which escaped text can't imitate.
- **The host judges signatures, the container judges the ledger.** The container gets numbers and hashes only.
- **Files appear with a hard link.** That fails if the name exists, so there is no moment between looking and writing.

## D) Dependencies

None.

## E) Backend needed?

Yes: one read-only module in the existing image, one option and one script on the host. No new service, login, job or timer.

## Decision Log

- **`finding_events_no_truncate` counts in T-07-02** | **Alternative:** only what the start check looks at | **Trade-off:** the register says
  "the triggers that keep the events unchanged are on", and it goes first. The start check of the other commands does not change (2027-01-01)
- **A basis without KEV or CVSS fails T-15-03** | **Alternative:** only the checks of the acceptance status, which read a KEV that was not stored as
  "not in KEV" | **Trade-off:** the register says that a fact that should have been stored and is not there is `failed`. The status itself
  does not change (2027-01-01)
- **State events in the ledger without any risk decision fail T-03-02** | **Alternative:** not applicable | **Trade-off:** they get there only
  with a decision, so one is gone (2027-01-01)
- **The link to the model trace stays out of the history** | **Alternative:** print it as explain does | **Trade-off:** an auditor can't open it, and no address of
  an outside service gets into the evidence pack (2027-01-01)

## Implementation notes

Built as planned. `cve_triage.evidence` has the three steps and both commands. Split in existing code, without a change of behaviour:
`db.agent_problems`, `ledger.agent_connection`, `ledger.read_ledger`, `ledger.triggers_off`, `ledger.event_problems` and `explain.explanation`.
The section keys of the JSON start with a number, because the spec asks for sorted keys **and** for the same order as in the Markdown.
