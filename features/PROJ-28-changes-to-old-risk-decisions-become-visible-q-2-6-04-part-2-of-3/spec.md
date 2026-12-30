# PROJ-28: Changes to old risk decisions become visible (Q-2.6-04, part 2 of 3)
Source: issue #103 (written with /grill-with-docs + /to-spec)

## Problem Statement

A risk acceptance can't be changed through any login that a job or a person uses. But the database owner can switch the protection off, change an old decision and switch it on again, and nobody would see it. So an auditor has to trust the owner, not the record.

A second gap showed up in the 28 frozen decision cases. If a stored decision lacks the accepted priority or the software, the check for it passes or is left out. The explain tool then calls an acceptance `valid` although nobody can tell whether it still is.

## Solution

Every risk decision gets a record in a decision ledger, written by the database in the same transaction. Each record holds a hash of its content and of the record before it. One read-only command checks all of it and names what was changed, removed, added or moved.

A fact that was never stored makes an acceptance invalid, and the answer says which fact is missing. What can't be checked does not count.

The docs say plainly what this does not find yet. Signed checkpoints outside the server come in a later job.

## User Stories

**Checking the ledger**

1. As an auditor, I want every risk acceptance and revocation recorded in a chain of hashes, so that a later change shows.
2. As an auditor, I want the retirements and reopenings of such a finding in the same chain, so that its whole history is protected.
3. As an auditor, I want retirements from before the first acceptance recorded too, so that the history has no hole.
4. As an auditor, I want one command that checks everything, so that I don't have to read SQL.
5. As an auditor, I want one line per fault with the number of the record or event, so that I know where to look.
6. As an auditor, I want to see a changed, missing, added or moved record named as such, so that I can tell the cases apart.
7. As an auditor, I want an event that no longer matches its record named, so that a changed decision is noticed.
8. As an auditor, I want an event without a record named, so that a decision written around the ledger is noticed.
9. As an auditor, I want a missing or disabled trigger reported, so that I see when the protection itself is off.
10. As an auditor, I want the hash checked by other code than the code that wrote it, so that one mistake can't hide in both.
11. As an auditor, I want the build of the hash documented, so that I can check a record with my own tool.
12. As an auditor, I want the success message to say what it does not prove, so that I don't trust it too far.
13. As an auditor, I want the limits on one page in plain words, so that I know which attacks are not found yet.
14. As an auditor, I want to know that old decisions were recorded as they were on the day of the migration, so that I don't take them for proven.
15. As a data protection officer, I want no name and no free text of a decision in the output, so that it can be shared or logged.
16. As a developer, I want the same content as JSON, so that a later job can read it.

**Deciding**

17. As a risk owner, I want the record written without an extra step, so that deciding stays as it is.
18. As a risk owner, I want no decision stored if the ledger can't be written, so that no decision exists without a record.
19. As a risk owner, I want `accept` to refuse when the latest analysis stored no software, so that I don't write an acceptance that is invalid at once.
20. As a risk owner, I want `revoke` to work in that case too, so that I can always take an acceptance back.

**Reading a decision**

21. As an auditor, I want an acceptance without a recorded priority shown as no longer valid, so that a missing fact doesn't pass as a good one.
22. As an auditor, I want the same for an acceptance with a login and without recorded software, so that an unknown version isn't covered.
23. As an auditor, I want the answer to say `not recorded` instead of `raised` or `changed`, so that I'm not told about a change nobody saw.
24. As the operator, I want the weekly digest and the explain tool to agree, so that I don't get two answers about one acceptance.
25. As an auditor, I want decisions from before migration 008 judged on software as today, so that they don't all become invalid for a fact nobody stored then.

**Running it**

26. As the maintainer, I want nobody to be able to insert into the ledger, not even the risk owner, so that only the database writes it.
27. As the maintainer, I want two decisions at the same moment to leave an intact chain, so that a busy minute doesn't look like an attack.
28. As the maintainer, I want to check while jobs are running, so that a decision written meanwhile doesn't look like a fault.
29. As the maintainer, I want to apply the migration twice without harm, so that I don't have to remember whether I did.
30. As the maintainer, I want the other jobs to run on a database without the migration, so that I can roll out in any order.
31. As the maintainer, I want one line with the file to apply when the migration is missing, so that I'm not stuck.
32. As the maintainer, I want exit codes that tell a broken ledger from a check that could not run, so that a later job can react to each.
33. As the maintainer, I want a restored backup to verify, so that a restore doesn't break the evidence.
34. As the maintainer, I want the dashboard, shared memory and the text of the other digests unchanged, so that this change is small enough to check.
35. As a visitor of the repo, I want every attack shown by a test, also those that are not found yet, so that I can see what the claim rests on.

## Implementation Decisions

"Why", "Terms", "Decisions", "What to build", "Tests", "Out of scope", "Acceptance" and both appendices are the maintainer's brief with the maintainer's later changes: the trigger never repairs the ledger (C2), and a pair whose only decision was deleted can be accepted again. Everything else is the brief word for word; the only other additions are the pointers in bold brackets. Paths, names and messages are given on purpose: they are part of the decision.

**Order of precedence:** the notes C1 to C8 and G1 to G9 in Further Notes, then the brief. **Read Further Notes before you start.** Where a note and the brief differ, the note comes from a comparison with the code at `2326670` and trials on Postgres 17, first of the first version of Appendix A, then of the version below.

### Why

A risk acceptance can't be changed through any login the jobs or a person use (PROJ-22). The database owner can still switch the protection off, change an old decision and switch it on again. Nobody would see it. `docs/cve-triage/decisions.md` names this under Limits.

After this job, every risk decision has a record in a **decision ledger**. Each record holds a hash of its content and of the record before it. One command checks all of it and names what was changed, removed, added or moved.

Part 1 is on main: 28 frozen decision cases. They showed a second gap, which this job closes too (section 4). Part 3 comes later: signed checkpoints with a copy on another computer.

### Terms

- **Ledger event:** a finding event that belongs in the ledger: every `risk_accepted` and `acceptance_revoked`, and every `retired` and `reopened` event of a pair that has at least one of them, older ones included. Approvals (`analysis_approved`) are not risk decisions and stay out.
- **Ledger record:** one row in `cve.decision_ledger`: number, event id, the content of the event as text, time of recording, hash of the record before, own hash.
- **Chain:** the records in the order of their numbers, without a gap.

### Decisions

- **The database writes the record in the same transaction as the decision,** with a trigger. No collector job, no timer, no new login, no new password. Without a record there is no decision: if the ledger can't be written, the insert fails.
- **No role may insert into the ledger,** not even the risk owner. Only the trigger's function does, with the owner's rights and a fixed `search_path`.
- **The trigger records only what is new:** the finding events of the current statement, and with the first risk decision of a pair also its older `retired` and `reopened` events. An event that has no record for any other reason stays without one, so `verify` keeps finding it. The migration takes in decisions that exist already, but only into an empty ledger. Applied again, it adds nothing.
- **Old decisions are taken in as they are today.** The ledger can't say whether they were changed before. The docs say so.
- **SQL writes the hash, Python checks it.** `verify` computes every hash again with `hashlib` from the stored text and does not call the SQL function. So one mistake can't hide in both.
- **`verify` only reads** and repairs nothing. There is no repair command. A fault stays visible for good. If it has a harmless cause, a person writes that down outside the ledger.
- **No blockchain, no new dependency, no model call.**

### What to build

#### 1. Migration `db/migrations/010_decision_ledger.sql`

Same style as 008 and 009: header comment with purpose and the one apply command, idempotent, applied by hand as the owner with `-v agent_user=...`. It must run inside one transaction (`ops/create-estate-db.sh`) and in PGlite, where the dashboard strips every `SELECT format(...) \gexec`. No `DO` block, no other psql command.

**Appendix A was tried**, use it apart from header and formatting. How it works:

- The hash is SHA-256 over six parts joined with a line feed, in UTF-8: `ledger-v1`, number, event id, time of recording, hash before, content. The content is the last part, so line feeds in it are harmless. The first record uses 64 zeros as the hash before.
- Times and dates are written as fixed UTC text, so the server settings `TimeZone` and `DateStyle` don't matter.
- An advisory lock lets only one transaction at a time add records. So two decisions at the same moment can't get the same number, and a retirement that runs next to a first acceptance is not missed.
- `cve.ledger_source` is the one definition of what belongs in the ledger. The function `cve.ledger_add(bigint[])` and `verify` both use it.
- The ledger is append-only like the other audit tables: the same trigger function, and no UPDATE, DELETE or TRUNCATE for anybody.
- The documented apply command has `--single-transaction`. Otherwise an event between creating the trigger and taking in the old decisions would fill the ledger first, and the old ones would be left out.
- The header command of 010 differs from 008 and 009 on purpose, because of `--single-transaction`. The loop in `README.md` stays as it is.

#### 2. `python -m cve_triage.ledger verify [--json]`

Runs as the agent, like the explain tool: `docker compose run --rm -T cve-triage python -m cve_triage.ledger verify`. It reads everything in one read-only transaction with one snapshot (`REPEATABLE READ`), so a decision written meanwhile can't look like a fault. It keeps the check of the agent's rights. **[C1, G1]**

| It checks | Message (one line each) |
|---|---|
| numbers start at 1 and have no gap | `record #3 missing`, `records #3 to #5 missing` |
| each record names the hash of the one before | `record #4 does not follow the record before it` |
| each hash fits its record | `record #2 was changed` |
| the event of each record still exists **[G9]** | `event #111 of record #3 is gone` |
| the event still has the recorded content | `event #114 is not what record #6 says` |
| each ledger event has a record | `event #115 has no record` |
| the ledger triggers and the append-only triggers of both tables exist and are on, for UPDATE, DELETE and TRUNCATE | `trigger NAME on cve.TABLE missing or disabled` |

- Fault: every message, then `Ledger broken: N problems`, exit 1. **[G8]**
- No fault: `Ledger intact: 14 records for 3 findings, last record #14 of 2027-01-12, hash 1a2b3c4d5e6f`, then the line `This shows that nothing was changed since it was recorded, not that a decision was right. Not found yet: records at the end removed together with their events, or a chain built again up to its end.`, exit 0. Empty ledger: `Ledger intact: no records yet`, exit 0.
- Database without 010: one line `refusing: apply db/migrations/010_decision_ledger.sql to this database (NAME)`, exit 2. A database that can't be reached: one line, exit 2. Never a traceback. **[G2]**
- **No name and no free text of a decision in the output,** only numbers, ids and hashes. `--json` has the same content.

#### 3. Who may read it

`cve_agent` gets SELECT on the ledger and on `cve.ledger_source`. `cve_risk_owner` gets nothing new. The other jobs must run on a database without 010 as before: do not add the ledger to the agent's start check.

#### 4. A fact that was never stored makes an acceptance invalid

Today `acceptance_status` passes or leaves out a check if the decision never stored the fact. Confirmed by the maintainer: what can't be checked does not count.

- **Priority:** no `final_priority` in the basis: the check `priority` fails, value `accepted priority not recorded`. **[G6, G7]**
- **Software:** no list `software` in the basis **and** a login in `recorded_by`: the check `software` fails, value `accepted software not recorded`. A decision without a login (from before migration 008) keeps today's behaviour: no such check.
- The answer sentence and the column "What changed" of the weekly digest then say `accepted priority not recorded` or `accepted software not recorded`, not `priority raised` or `software changed`.
- The weekly digest must read `recorded_by` too, or it would decide differently from the explain tool.
- **`decide accept` refuses** if the latest analysis stored no software names, because the acceptance would be invalid at once: `refusing: the latest analysis of this finding (cve.analyses#ID) stored no software; run the triage first`. `revoke` still works. **[C4, G5]**
- `test_decision_cases.py`: `KNOWN_GAPS` becomes empty, so remove it and its test. **Do not touch `cases-decisions.yaml`.** All 28 cases must give their expected result.
- Existing tests that hold the old behaviour: `test_analysis_without_stored_cpe_names` (accept now refuses) and `test_decide_and_explain_against_postgres` (its analysis needs software names).

#### 5. Docs

- New page `docs/cve-triage/ledger.md`: what is in it, how the hash is built, the verify command with a real example, each message and what to do, limits, apply 010 to a running server.
- **Limits, in plain words:** a valid chain shows that nothing was changed since recording, not that a decision was right. Not found yet: the owner removes the last records **and** their events, or changes an event and builds the whole chain again. Signed checkpoints outside the server come in part 3. Decisions from before 010 are recorded as they were on that day. **[G4]**
- `docs/cve-triage/decisions.md`: update the Limits about the database owner, remove the one about facts that were never stored, correct the sentence about two failing cases, add the new rule to the check table. `scheduling.md`: 010 next to 009. **[C6]** `README.md`: migrations table, apply loop, "002 to 010". `GLOSSARY.md`: decision ledger, ledger record, acceptance status. **[C8]** `CODING_STANDARDS.md` rule 3: the ledger, written only by its trigger.
- `docs/backup.md` needs no change: the backup finds the new table by itself.

## Testing Decisions

**What a good test does here:** it attacks or uses the system from outside and checks the exact line and exit code. It does not look at how the code is split.

**Where to test, highest place first:**

- `verify` as a command, run as `cve_agent` on a real Postgres database that the test created: all attacks, rights and exit codes.
- The check itself as one function on lists of records, events and trigger states, without a database: every message of the table. The command uses the same function.
- The places that exist already: the commands `decide` and `explain`, the weekly digest, and the 28 frozen cases. Section 4 needs no new one.

**Prior art:** `test_risk_owner_pg.py` and `test_watch_pg.py` create their own database, apply migrations up to a chosen number and log in as each role. `test_acceptances_pg.py` checks that digest and explain tool agree. `test_decision_cases.py` plays the frozen cases. Tests with two connections or a restored dump need their own database, not the shared one that is rolled back.

### Tests

Failing test first. All data made up. **No `xfail` and no `skip`:** CI counts both as skipped tests and fails. **[C7]**

Offline, on lists of records: the intact chain, the empty ledger, every message of the table, the hash of one record against a fixed value written out in the test.

Postgres (as the owner on a throwaway copy, append-only triggers off for the attack only):

- change the content of a record; change its time; change an event; delete a record in the middle, the first one, an event; insert a record at the end and in the middle; swap two records; cut off the last record: **each is found, with the expected message**; **[G3]**
- change a record and compute its own hash again: found at the next record;
- a decision written while the ledger trigger was off: found, and so is a trigger that is still off;
- each of these is **still found after further events**, of another pair and of the same pair: the last record cut off; the last record cut off and its event changed; a decision written while the ledger trigger was off;
- the only decision of a pair is deleted while its retirement has a record, then the risk is accepted again: the new acceptance is stored with a record, and `verify` still reports `event #N of record #M is gone`, also after further events;
- the same pair before it is accepted again: only the deleted decision is reported, nothing about the retirement; **[G9]**
- the two attacks that are **not** found yet, as tests that say so: last record and its event removed together; event changed and the whole chain built again. Part 3 turns them around;
- `cve_agent` and `cve_risk_owner` can neither insert, change, delete nor truncate the ledger, nor call `cve.ledger_add()`. The risk owner can't read it;
- the migration applied twice adds nothing, also when a record is missing at the end;
- 010 on a database with old decisions takes them in, in the order of their ids, and leaves out state events of pairs without a risk decision;
- a pair retired before its first acceptance: the old event comes into the ledger with the acceptance; an approval alone does not;
- two connections at the same time, an acceptance and a retirement of the same pair: intact chain, both recorded;
- a decision with umlauts, line feeds and `7.20` in its basis verifies; the same with another `TimeZone` and `DateStyle` of the session;
- a dump restored into a new database verifies;
- on a database with migrations up to 009: the triage job starts as before, `verify` gives its one line.

The eval regression test, all 28 cases, and the tests of `dashboard/`, `hive/` and `agents/doc_triage` stay green. **[C3]**

### Acceptance

In the pull request: CI green with 0 skipped, every attack of the list shown by a test, all 28 decision cases as expected.

After the merge, by the maintainer: 010 on both estate databases, image built again, `verify` on both gives `Ledger intact`, and the synthetic acceptance on `fw-ot-01` is a record.

## Out of Scope

- Signatures, checkpoints, a copy outside the server, a scheduled `verify` and a message on a fault: part 3.
- The ledger in the explain tool, dashboard, shared memory or digests; evidence packs.
- A ledger for approvals, for the document triage or for the document intake template.
- `.github/`, `.factory/`, `ci/`. The factory applies nothing to a live database.

## Further Notes

### Where the brief and the code differ

Each point was checked against `2326670`; "tried" means it was run on a throwaway Postgres 17.

- **C1. The rights check would hide the trigger message.** The agent's start check (`require_least_privilege`) already stops when `finding_events_append_only` is missing or off. Tried: it ends with `refusing to start: role 'cve_agent' breaks least privilege (trigger finding_events_append_only ...)`, so `verify` would never print its own line. **Rule:** `verify` keeps the check of the rights, but a missing or disabled trigger is a fault of the ledger there: one line as in the table, all other checks still run, exit 1. The start check of the jobs does not change.
- **C2. The trigger of the first Appendix A repaired the end of the chain.** It added every missing record on each new event. So a cut-off last record was found only until the next event, and a cut-off record with a changed event was not found at all after it. **Rule:** Appendix A below is a new version that never repairs. All three cases stay visible.
- **C3. A shell test names the migrations.** `ops/tests/test_create_estate_db.sh` expects exactly 002 to 009 and fails with 010 (tried). Extend it to 010. The brief does not list it.
- **C4. "Run the triage first" does not help in that case.** The triage does not assess a pair again only because its analysis has no software names; `test_analyses_without_stored_names_cause_no_wave` pins that. The pair stays refused until another fact changes. The triage has stored the names since its first version with analyses, so this concerns only rows written another way. **Rule:** the message stays as in the brief and the triage does not change. `decisions.md` says in one sentence that a new analysis comes only when a fact of the pair changes.
- **C5. The trial ran on Postgres 16, the stack and CI use 17.** Tried again on 17, with 010 applied twice: the existing suite of `agents/cve_triage` gives 853 passed, 0 skipped, with the first version of Appendix A and with the version below. The login test named in Appendix B passes there.
- **C6. After 002 the agent can't read the ledger.** 002 takes away all its rights on the tables, and 008 does not give this one back (tried). The header of 008 and `decisions.md` say "008 last". **Rule:** the header of 010 and `decisions.md` say: apply 010 again after 008. The file of 008 stays untouched.
- **C7. "CI fails on a skipped test" holds for the Postgres jobs only.** The offline job skips the Postgres tests on purpose. "0 skipped" in Acceptance means the jobs with a database.
- **C8. Two docs are a little different from what the brief assumes.** `GLOSSARY.md` already has "Acceptance status": extend that entry with the missing facts, do not add a second one. The example output in `docs/backup.md` says 9 tables for an estate database; with 010 there is one more. It is an example of one run and stays, as the brief says.

### What the brief leaves open

These are defaults, chosen to fit the brief and the existing code.

- **G1. Exit code when the rights check refuses:** 2, with its one line. It would be 1 today, the same as a broken ledger.
- **G2. 010 only partly there:** if the table, the view or the right to read them is missing, `verify` gives the line for a missing migration and exits 2. Otherwise C6 would end in a traceback.
- **G3. The record after a gap:** its hash before is not compared, because the record it names is gone. The gap has its own message. So a deleted record #3 gives `record #3 missing` and `event #N has no record`, and no third line about #4. The same holds for a deleted first record.
- **G4. A chain built again from any record to the end is not found,** not only the whole chain. For the last record that means: its time changed and its own hash computed again. The limits say "from there to the end".
- **G5. "No software names"** in `decide accept` means missing, null or an empty list. In the acceptance status an empty list is a list and behaves as today.
- **G6. A decision without `final_priority` fails the check also without a login.** The brief exempts old decisions only from the software rule. Old decisions stored the priority, so none is affected.
- **G7. Source of the two new failures:** the decision event (`cve.finding_events#ID`), because that is where the fact is missing.
- **G8. A count of one** is written in the singular: `1 record for 1 finding`, `1 problem`.
- **G9. Where `verify` looks for an event:** `verify` checks in `cve.finding_events` whether an event exists. A `retired` or `reopened` event that exists but is not in `cve.ledger_source` because its pair has no risk decision any more is neither reported as gone nor as changed; its content is not compared until the pair has a risk decision again. Every other recorded event outside the view is reported as changed (for example a decision turned into an approval; added in the review of PR #105).

### What else was tried

- An acceptance and a retirement of the same pair at the same moment, 20 times, with the first version of Appendix A: chain intact, both events recorded every time. Appendix B lists this as not tried.
- Section 4 in a quick version, on Postgres 17: four tests fail and no others. Two are k26 and k27, only because `KNOWN_GAPS` is still there. The other two are the ones the brief names.
- Both roles were refused for INSERT, UPDATE, DELETE, TRUNCATE and the function that writes the ledger (`cve.ledger_collect()` then, `cve.ledger_add()` now). The agent can read the ledger and the view, the risk owner neither.
- With another `TimeZone` and `DateStyle` in the session the chain still verified, with an umlaut, a line feed and `7.20` in the decision.
- Not tried again here: the dashboard's PGlite tests and the restored dump. Both are in Appendix B.

## Appendix A: the migration that was tried

```sql
CREATE TABLE IF NOT EXISTS cve.decision_ledger (
    seq          bigint PRIMARY KEY CHECK (seq > 0),
    event_id     bigint NOT NULL UNIQUE,
    content      text NOT NULL,
    recorded_at  text NOT NULL,
    prev_hash    text NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    hash         text NOT NULL UNIQUE CHECK (hash ~ '^[0-9a-f]{64}$')
);

DROP TRIGGER IF EXISTS decision_ledger_append_only ON cve.decision_ledger;
CREATE TRIGGER decision_ledger_append_only
    BEFORE UPDATE OR DELETE ON cve.decision_ledger
    FOR EACH ROW EXECUTE FUNCTION cve.block_mutation();
DROP TRIGGER IF EXISTS decision_ledger_no_truncate ON cve.decision_ledger;
CREATE TRIGGER decision_ledger_no_truncate
    BEFORE TRUNCATE ON cve.decision_ledger
    FOR EACH STATEMENT EXECUTE FUNCTION cve.block_mutation();

CREATE OR REPLACE FUNCTION cve.utc_text(t timestamptz) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT to_char(t AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
$$;

-- The events that belong in the ledger, each with its content as one text.
CREATE OR REPLACE VIEW cve.ledger_source AS
    SELECT e.id AS event_id,
           jsonb_build_object(
               'id', e.id, 'run_id', e.run_id, 'cve_id', e.cve_id, 'host_id', e.host_id,
               'event', e.event, 'reason', e.reason, 'detail', e.detail, 'actor', e.actor,
               'rationale', e.rationale, 'valid_until', to_char(e.valid_until, 'YYYY-MM-DD'),
               'recorded_by', e.recorded_by, 'created_at', cve.utc_text(e.created_at))::text AS content
      FROM cve.finding_events e
     WHERE e.reason IN ('risk_accepted', 'acceptance_revoked')
        OR (e.event IN ('retired', 'reopened')
            AND EXISTS (SELECT 1 FROM cve.finding_events d
                         WHERE d.cve_id = e.cve_id AND d.host_id = e.host_id
                           AND d.reason IN ('risk_accepted', 'acceptance_revoked')));

-- Adds one record per event id, in the order of the ids. Only the trigger and this file call it.
CREATE OR REPLACE FUNCTION cve.ledger_add(event_ids bigint[]) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    s record;
    last_seq bigint;
    last_hash text;
    at text;
    added integer := 0;
BEGIN
    SELECT l.seq, l.hash INTO last_seq, last_hash FROM cve.decision_ledger l ORDER BY l.seq DESC LIMIT 1;
    last_seq := coalesce(last_seq, 0);
    last_hash := coalesce(last_hash, repeat('0', 64));
    FOR s IN SELECT x.event_id, x.content FROM cve.ledger_source x
              WHERE x.event_id = ANY (event_ids) ORDER BY x.event_id
    LOOP
        last_seq := last_seq + 1;
        at := cve.utc_text(clock_timestamp());
        INSERT INTO cve.decision_ledger (seq, event_id, content, recorded_at, prev_hash, hash)
        VALUES (last_seq, s.event_id, s.content, at, last_hash,
                encode(sha256(convert_to(concat_ws(E'\n', 'ledger-v1', last_seq, s.event_id, at, last_hash, s.content), 'UTF8')), 'hex'))
        RETURNING hash INTO last_hash;
        added := added + 1;
    END LOOP;
    RETURN added;
END;
$$;

-- The new events of this statement, and for the FIRST risk decision of a pair also its older state events.
-- Any other event without a record stays without one, so that verify keeps finding it: never repair here.
CREATE OR REPLACE FUNCTION cve.ledger_after_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- one writer at a time; held until the end of the transaction
    PERFORM pg_advisory_xact_lock(hashtextextended('cve.decision_ledger', 0));
    PERFORM cve.ledger_add(ARRAY(
        SELECT n.id FROM new_events n
        UNION
        SELECT e.id
          FROM new_events n
          JOIN cve.finding_events e ON e.cve_id = n.cve_id AND e.host_id = n.host_id
         WHERE n.reason IN ('risk_accepted', 'acceptance_revoked')
           AND e.event IN ('retired', 'reopened')
           AND NOT EXISTS (SELECT 1 FROM cve.decision_ledger l WHERE l.event_id = e.id)
           AND NOT EXISTS (SELECT 1 FROM cve.finding_events d
                            WHERE d.cve_id = n.cve_id AND d.host_id = n.host_id
                              AND d.reason IN ('risk_accepted', 'acceptance_revoked')
                              AND d.id NOT IN (SELECT id FROM new_events))));
    RETURN NULL;
END;
$$;
DROP TRIGGER IF EXISTS finding_events_ledger ON cve.finding_events;
CREATE TRIGGER finding_events_ledger
    AFTER INSERT ON cve.finding_events
    REFERENCING NEW TABLE AS new_events
    FOR EACH STATEMENT EXECUTE FUNCTION cve.ledger_after_event();

REVOKE ALL ON FUNCTION cve.ledger_add(bigint[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION cve.ledger_after_event() FROM PUBLIC;

-- Decisions from before this file: only into an empty ledger. Applied again, this adds nothing.
SELECT cve.ledger_add(ARRAY(SELECT event_id FROM cve.ledger_source))
 WHERE NOT EXISTS (SELECT 1 FROM cve.decision_ledger);

SELECT format('GRANT SELECT ON cve.decision_ledger, cve.ledger_source TO %I', :'agent_user') \gexec
```

## Appendix B: what was tried on 2026-12-30

Postgres 16 with all migrations, a throwaway `verify` of 60 lines, decisions written as `cve_risk_owner`, state events as `cve_agent`.

- 10 kinds of attack found: changed content, time and event; deleted record (middle, first) and event; inserted at the end; two records swapped; last record cut off; decision written with the trigger off. The two named under Limits were not found, as expected.
- Both roles were refused for all six writing statements tried, the function call included.
- 1,500 state events in one run took 0.5 s with the trigger. A dump restored into a new database had the same fingerprints and verified. Three connections writing at once (different pairs) left an intact chain; the same pair was not tried.
- The existing suite passed with the migration, except for one login test that also fails without it on that database, because it accepted every password. The dashboard's PGlite tests passed.
- With section 4 tried in a quick version, all 28 cases gave their expected result.
- Second version of Appendix A, tried on the same day on Postgres 16: the same 10 attacks found, and the three of C2 also after further events of another pair, the cut-off record also after a decision of the same pair. An acceptance and a retirement of the same pair at the same time, in both orders: the second waited, both recorded, chain intact. 1,500 state events took 0.3 s. Applied again twice: nothing added. Old decisions taken in, restored dump verified, existing suite and PGlite tests as before.
