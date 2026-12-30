# PROJ-29: The decision ledger gets signed checkpoints and a daily check (Q-2.6-04, part 3 of 3)
Source: issue #106 (written with /grill-with-docs + /to-spec)

## Problem Statement

The decision ledger shows when an old risk decision was changed, but only if somebody runs the check, and not in two cases. The database owner can remove the last records together with their events, or change an event and build the chain again up to its end. Both look intact today. So an auditor still has to trust the owner for the newest decisions, and nobody is told when something is wrong.

## Solution

Every day the server checks the decision ledger of every estate and signs the number and hash of its last record. The key for that is outside the database and outside every container. A second computer keeps a copy of each of these signed ledger checkpoints and notices if one disappears or changes. A fault gives one Telegram message a day until its cause is gone.

The docs say plainly what is still not found, above all a decision that was written and removed between two runs.

## User Stories

**Finding a change**

1. As an auditor, I want the last record of each ledger signed every day, so that the end of the chain can't be cut off unseen.
2. As an auditor, I want a removed record named with its number, so that I know what is missing.
3. As an auditor, I want a record that differs from its signed checkpoint named, so that a rebuilt chain is noticed.
4. As an auditor, I want both faults found after further decisions too, so that new records can't hide them.
5. As an auditor, I want all ledger checkpoints compared and not only the newest, so that a new signature can't cover an old change.
6. As an auditor, I want an edited, unsigned or foreign ledger checkpoint reported, so that the proof itself can be checked.
7. As an auditor, I want a ledger checkpoint of another database or number refused, so that a valid signature can't be moved.
8. As an auditor, I want to check a signature with standard tools, so that I don't have to trust this code.
9. As an auditor, I want to see how many records have no ledger checkpoint yet, so that I know what is not covered.
10. As an auditor, I want the limits written down, so that I don't trust the ledger for more than it shows.

**The daily job**

11. As an operator, I want the check to run every day without me, so that a fault does not wait for somebody to look.
12. As an operator, I want every estate database found at run time, so that a new estate is not forgotten.
13. As an operator, I want a dropped table or database reported, so that a missing ledger is not taken for a good one.
14. As an operator, I want every database checked even if the first one has a fault, so that I see the whole picture.
15. As an operator, I want a good database never to hide a bad one, so that I can rely on the exit code.
16. As an operator, I want "broken" and "could not be checked" kept apart, so that a Docker fault does not look like an attack.
17. As an operator, I want one Telegram message a day while a fault lasts, so that I can't forget it.
18. As an operator, I want the message to name the next command, so that I know what to do.
19. As an operator, I want no database name, number or hash in the message, so that a chat service learns nothing about the estate.
20. As an operator, I want a check that writes nothing, so that I can look at a fault without changing anything.
21. As an operator, I want nothing signed while there is a fault, so that a bad state never gets a signature.
22. As an operator, I want no new file when there is no new decision, so that the folder stays small.
23. As an operator, I want the job skipped until its key is set up, so that an update does not send alerts.
24. As an operator, I want one clear line if the key is missing, readable for others or has a passphrase, so that I can fix it.
25. As an operator, I want the weekly watch to know the job, so that I notice when it did not start.
26. As a risk owner, I want to start the job right after an important decision, so that it is covered at once.
27. As a maintainer, I want the signing key outside every container, so that a fault in an agent can't reach it.
28. As a maintainer, I want a run that breaks off to leave no half ledger checkpoint, so that the next run works.

**The second computer**

29. As an auditor, I want each ledger checkpoint copied to a second computer, so that whoever controls the server can't change the past unseen.
30. As an auditor, I want one that was changed and signed again with the real key found there, so that a stolen key is not enough.
31. As an auditor, I want one that is gone from the server reported and my copy kept, so that the proof survives.
32. As an operator, I want new ones taken only with a valid signature, so that the copy holds nothing false.
33. As an operator, I want the public key put there by hand and never fetched, so that the server can't choose it.
34. As an operator, I want this in the script that already runs, so that there is no second job and no new login.
35. As an operator, I want a fault here to leave the backups alone, so that I don't lose one protection because of the other.
36. As an operator, I want at most one notification in 24 hours, so that a run every 5 minutes does not flood me.
37. As an operator, I want to see the newest copied ledger checkpoint per database, so that I know the copy is up to date.
38. As an operator who has not set this up, I want the backups to work as before, so that the update forces nothing on me.

**Later**

39. As a maintainer, I want to change the key without making old ledger checkpoints invalid, so that the history stays checkable.
40. As a maintainer, I want the restore steps to say what to do with newer ledger checkpoints, so that a rightful restore does not end in a lasting alarm.
41. As a reader of the public repo, I want the two known gaps turned into tests that find them, so that I can see the claim is true.

## Implementation Decisions

"Why" to "Docs" below, "Tests", "Out of Scope", "Acceptance" and Appendix A are the maintainer's brief word for word. The only additions are the pointers in bold brackets. Paths, names and messages are given on purpose: they are part of the decision.

**Order of precedence:** the notes C1 to C12 and G1 to G13 in Further Notes, then the brief. **Read Further Notes before you start.** They come from a comparison with the code at `30dbccb` and from trials.

### Why

Since PROJ-28 `python -m cve_triage.ledger verify` finds a changed, removed, added or moved risk decision. `docs/cve-triage/ledger.md` names three gaps:

1. The owner removes the last records **and** their events: not found.
2. The owner changes an event and builds the chain again up to its end: not found.
3. Nobody runs the check on a schedule, and no message comes on a fault.

After this job, the server signs the end of an intact ledger every day, a second computer keeps a copy of each signature, and a fault gives one Telegram message.

### Terms

- **Ledger checkpoint:** a small signed text file: database, number and hash of the last record at that moment. In this repo "checkpoint A/B" already means a build stage, so always write "ledger checkpoint" where the two could be mixed up.
- **Covered:** a record whose number is not above the newest valid ledger checkpoint.

### Decisions

- **The signing key lives on the server's host, outside every container** (choice of the maintainer). No container mounts it, no container gets its path. The database owner alone can't sign. Somebody who controls the whole host can, and then the copy on the second computer shows it.
- **`ssh-keygen -Y sign` and `-Y verify`** with an Ed25519 key. It is there on the server and on macOS, so there is no new dependency. Namespace and identity are both `agent-ops-ledger`.
- **Only an intact ledger is signed.** With any fault nothing is signed and nothing is repaired. **[G1]**
- **A ledger checkpoint is written only if the ledger has new records,** never changed and never deleted, on neither computer.
- **The check covers every estate database,** found at run time, not from a list.
- **The copy goes with `ops/fetch-backups.sh`,** which already runs on the second computer. No new launchd job, no new login.
- No migration, no model call, no blockchain.

### What to build

#### 1. `python -m cve_triage.ledger checkpoint`

Reads `NUMBER HASH` lines on stdin (ledger checkpoints whose signature the host has checked), one snapshot of the database as `verify` does, and runs the same check. In addition:

| Message | When |
|---|---|
| `record #3 of a signed checkpoint is gone` | the ledger has no record with that number |
| `record #3 is not the one of its signed checkpoint` | its hash is another one |

- Messages go to **stderr**, as with `verify`: **[C1]** every problem, then `Ledger broken: N problems`, exit 1. Intact: `Ledger intact: 14 records, 2 without a checkpoint before this run`, exit 0. Can't check: one line, exit 2. Input that is not in the format: exit 2. **[G8]**
- **stdout** has at most one line, `NUMBER HASH` of the last record, only if the ledger is intact and has records without a checkpoint.
- No name and no free text of a decision, as before.
- `verify` itself stays as it is, apart from the text about limits: it doesn't know the ledger checkpoints, and says that `ops/ledger-check.sh --verify` does. **[C4]**

#### 2. `ops/ledger-check.sh [--verify]`

The job on the host. For each estate database:

1. Read its ledger checkpoints and check each: file name, database, number in the name, format, signature. A bad one is a fault: `NAME: checkpoint FILE has no valid signature`.
2. Give the good ones to `docker compose run --rm -T cve-triage python -m cve_triage.ledger checkpoint` with `CVE_DB=NAME`. **[C9]**
3. If everything was right and there is something new: write and sign one ledger checkpoint. With `--verify` this step is left out and nothing is written.

- **Estate databases:** every database with a table `cve.finding_events` **and** every database that has a folder of ledger checkpoints. So a dropped table or database is a fault, not silence. None at all: exit 2. **[C5, G7]**
- **Files:** `.state/ledger-checkpoints/<database>/record-000000000014.txt` and `.txt.sig`, folders mode 700. The number has 12 digits. Content, five lines:

  ```text
  agent-ops ledger checkpoint v1
  database agent_ops_plant
  record 14
  hash <64 hex characters>
  signed 2027-01-12T04:30:07Z
  ```

- The answer of the container is data: before signing, it must be exactly a number and a hash, and the number must be higher than that of the newest checkpoint.
- Write to `.partial`, sign, check the own signature, then rename: signature first, text last. An existing file is never overwritten. **[G2, G3]**
- **Exit codes:** 0 all intact · 1 at least one ledger or ledger checkpoint is broken · 2 at least one could not be checked, none broken. **A good database must not hide a bad one before it** (that fault happened in the trial), and all databases are always checked.
- `docker compose run` also ends with 1 if Docker itself fails. It counts as broken only if the output has the line `Ledger broken: …`, otherwise as not checked. **[C9, G6]**
- Every line starts with the name of the database. **[G7]**

#### 3. The job `ledger-daily`

- `ops/run-job.sh`: new job in the allow-list, a script on the host like `backup-daily`. Not set up yet (`LEDGER_SIGNING_KEY` empty in `.env`): skipped as `not-configured`, like the others.
- `LEDGER_SIGNING_KEY` is the absolute path of the private key. Beside it is `<path>.signers`, the file with the public key(s) for the check. Set but missing, readable for others, or with a passphrase: exit 2 with one clear line. **[G4, G5]**
- Timer **05:30 Europe/Berlin, every day**, before the backup at 05:45: so no backup is older than the newest ledger checkpoint of a scheduled run. **[C12]** Add it to `install-timers.sh` and to `PLAN` in `watch.py` (a test compares both). **[C2, C11]**
- Telegram text of its own instead of the general one. Exit 1: `⚠️ agent-ops: the decision ledger on HOST is broken. An old risk decision or its proof was changed. Run ops/ledger-check.sh --verify and read docs/cve-triage/ledger.md`. Exit 2: `⚠️ agent-ops: the decision ledger on HOST could not be checked. Run ops/ledger-check.sh --verify`. No database name, number or hash in the message. It comes every day until the cause is gone; that is on purpose.

#### 4. The copy: `ops/fetch-backups.sh`

After the backups, in the same run: **[C6]**

- The public keys are in `ledger-signers` in the local folder. **They are put there by hand once and never fetched from the server.** Without that file: one line per run is too much noise at 5 minutes, so stay silent, fetch no ledger checkpoints, and show it in `--status`. **[C3, G9]**
- **What is here must be there, unchanged.** Otherwise a fault: `ledger: checkpoint DB/FILE is here, but gone on the server` or `ledger: checkpoint DB/FILE is not the same on the server any more`. The local copy stays as it is. **[G10, G11]**
- **What is new there** is taken only with a valid signature, and only if name, database and number fit the content. Otherwise a fault: `ledger: checkpoint DB/FILE has no valid signature`.
- Names from the server are data, as in the rest of the script: exact pattern only, a limit on the size of each file, never a path outside the folder. Files with `.partial` are ignored.
- A fault here is exit 1 and a notification on the screen, **at most one per 24 hours**, while the log has a line per run. It must not stop the backups: they are fetched, cleaned up and reported to the server as before.
- `--status` also names the newest copied ledger checkpoint per database.
- Bash 3.2 and BSD tools, as today; `ssh-keygen` is part of macOS.

#### 5. Docs

- `docs/cve-triage/ledger.md`: section "Signed checkpoints": what is signed, set up on the server and on the second computer (exact commands), each message and what to do, change of the key (the new public key is added to both files, the old one stays, or old checkpoints get invalid) **[G13]**, and new limits:
  - A decision that was written **and** removed or changed with a rebuilt chain between two runs is not found. After an important decision, run `ops/run-job.sh ledger-daily --force`.
  - Whoever controls the host can sign again and switch the job off. The copy on the second computer shows changed or missing checkpoints from the next fetch on, and the weekly watch shows a job that did not start. **[C7]** A new checkpoint of a forged ledger with a higher number is only found by comparing it with an older copy, so the check compares **all** ledger checkpoints, not only the newest.
  - The second computer compares ledger checkpoints, not the database.
  - The first ledger checkpoint covers the ledger as it was on that day.
- `docs/backup.md`: ledger checkpoints and signing key are not in the backup. In "The real restore": copy the ledger checkpoints back **from the second computer** to `.state/ledger-checkpoints` before the first run. If the restored backup is older than the newest checkpoint, the check rightly says that records are gone: move the newer checkpoints on both computers into a folder with a date and a note, by hand. **[G12]**
- `docs/watch.md`, `docs/cve-triage/scheduling.md`, **[C8, C10, C11]** `.env.example`, `README.md`, `GLOSSARY.md` (ledger checkpoint), `CODING_STANDARDS.md` rule 3 (never changed or deleted), `decisions.md` Limits.

## Testing Decisions

**What a good test does here:** it attacks or uses the system from outside and checks the exact line, the exit code and the files that exist afterwards. It does not look at how the code is split.

**Where to test, highest place first.** All of these places exist already; no new one is needed:

- `checkpoint` as a command with ledger checkpoints on stdin, run as `cve_agent` on a real Postgres database that the test created: both turned-around attacks, stdout, stderr and exit codes.
- The check itself as one function on lists of records, without a database: both new messages and the counts.
- `ops/ledger-check.sh`, `ops/run-job.sh` and `ops/fetch-backups.sh` as whole scripts, with stand-ins for Docker, curl, ssh and the notification, and a real `ssh-keygen`.

**Prior art:** `test_ledger_pg.py` has the attacks, `build_again` and the two tests to turn around. `test_ledger.py` checks the messages offline. `test_backup.sh` tests a host job with stand-ins, `test_fetch_backups.sh` has a server that is a temporary folder, `test_run_job.sh` checks jobs, alerts and timers. **[C2, C3, C11]**

### Tests

Failing test first. All data made up. **No `xfail` and no `skip`.**

Python, offline and on Postgres:

- both new messages; the stdout line only when intact and new; wrong input; no name or free text;
- **turn the two "not found yet" tests around:** `verify` alone still says nothing, `checkpoint` finds both, also after a further decision was written;
- the limit as a test: a record written and removed with its event before any ledger checkpoint is not found.

Shell, offline, with stand-ins as in the other tests and a real `ssh-keygen` with a throwaway key:

- first run, second run without a new file, a new record, `--verify` writes nothing;
- content edited, signature missing, signed with another key, a checkpoint copied to another database or another number: each a fault, nothing signed;
- broken in the first database and intact in the last: exit 1; not checked in the first and intact in the last: exit 2; both: exit 1;
- Docker fails with exit 1: not checked. A strange answer of the container is not signed;
- a database with checkpoints that is gone; an estate database without the ledger;
- key missing, key readable for others; `run-job.sh`: not configured, both Telegram texts, no key path or hash in them;
- in `test_fetch_backups.sh` (runs on a real Mac in CI too): new, again and silent, gone on the server, whole folder gone, **signed again with the real key**, invalid signature, old checkpoint under a new number, strange folder names, no `ledger-signers`, one notification in 24 hours, and in each fault the backups are fetched and reported as before.

The existing tests stay green, above all those of `fetch-backups.sh` and `backup.sh`. **[C2, C3, C4]**

## Out of Scope

- A time stamp service, a hardware key, a public log.
- Comparing the database with the second computer's copy from there.
- Ledger checkpoints in the explain tool, dashboard, digests or an evidence pack.
- Ledgers for approvals, the document triage or the template.
- `.github/`, `.factory/`, `ci/`. The factory applies nothing to a live server and makes no real key.

## Further Notes

### Where the brief and the code differ

Each point was checked against `30dbccb`. "Tried" means it was run, on macOS with Bash 3.2 and OpenSSH 10.5 or with Docker Compose 5.8.

- **C1. `verify` does not write its messages to stderr.** It prints the problems and `Ledger broken: …` to **stdout**; only the one line of exit 2 goes to stderr. The tests pin that. **Rule:** `verify` stays as it is. `checkpoint` writes all messages to stderr, because its stdout is only for the line to sign.
- **C2. The new timer changes the numbers of the watch tests.** Tried with the job in `PLAN` and its timer file: 22 tests fail, 19 in `test_watch.py` and 3 in `test_watch_eval.py`. A week has 42 slots then, not 35. **Rule:** change these numbers and nothing else in those tests. "The existing tests stay green" holds with this change and those in C3 and C4.
- **C3. An existing test forbids the new line in `--status`.** `test_fetch_backups.sh` compares the whole output of `--status` with one line, in a folder without `ledger-signers`. The brief wants a second line in exactly that case. **Rule:** the first line stays as it is, the lines about ledger checkpoints come after it, and the test is extended. Without a backup, `--status` stays one line and exit 1.
- **C4. The text about limits is pinned too.** `test_ledger.py` has it word for word, `ledger.md` shows it as an example, and `--json` has it as `limits`. The brief gives no new text. **Rule:** `This shows that nothing was changed since it was recorded, not that a decision was right. It does not know the signed checkpoints: ops/ledger-check.sh --verify compares the ledger with them.`
- **C5. A dropped table or database: "a fault" in section 2, exit 2 in Appendix A.** **Rule:** exit 2, as tried. The ledger can't be read, so nobody can say that it was changed. It is not silent: the message comes every day. A database that was created again and is empty gives exit 1, because its records are gone.
- **C6. `fetch-backups.sh` often ends before "after the backups".** It stops with exit 0 if the server has no backup, and with exit 1 after a wrong checksum, a name from the future, a broken transfer or a failed note to the server. A server under foreign control could offer one damaged backup and so switch off the comparison for good. **Rule:** once the server has answered, the ledger checkpoints are compared in every run, however the backup part ended. Output, exit code and clean-up of the backup part stay as they are; the script ends with 1 if either part has a fault. If the connection breaks, that is one line and exit 1, but not a fault of the ledger and no notification.
- **C7. The watch does not show every way to switch the job off.** If `LEDGER_SIGNING_KEY` is emptied, the job logs `not-configured`, and the watch says nothing about that, by design. With the kill switch off there is only a note. **Rule:** no change of behaviour. The limits in `ledger.md` name both cases next to the sentence about the weekly watch.
- **C8. A broken ledger appears in the text for the public issue.** The watch puts `ledger-daily failed on <day> (exit 1)` into the filled-in issue, like every failed job. A person has to press Create. **Rule:** no change in the code. `watch.md` explains both exit codes of the job and says to look at the ledger before creating a public issue.
- **C9. Compose writes to stderr too.** Tried: each `docker compose run` adds lines such as `Container … Running` between those of the command, and it starts Postgres if it is stopped. **Rule:** these lines do not appear in the output of `ledger-check.sh`. `docker compose --progress quiet run …` leaves them out (tried), and an error of Docker itself still has to be shown. Docker's own failures gave exit 1 without an image or without the daemon, and 127 for an unknown program: all are "not checked".
- **C10. Exit code 2 has another meaning in `scheduling.md`.** The table there says: refused by `run-job.sh`, no failure alert. **Rule:** add `ledger-daily` to the rows for 1 and 2, with its own alert.
- **C11. Places the brief does not list:**
  - `install-timers.sh` also has a list of scripts that it makes executable.
  - CI's `shell` job starts only `test_run_job.sh`, and `.github/` is out of scope. So the new shell test is started from there.
  - `CODING_STANDARDS.md` rule 6 says that `fetch-backups.sh` "only reads backups".
  - `docs/stack.md` lists the programs on the host. `docs/backup.md` needs the ledger checkpoints under "Not saved" and in the set-up of the second computer, where the script has to be copied again.
  - `ledger.md` and `decisions.md` say in several places that part 3 is still to come.
- **C12. "No backup is older than the newest ledger checkpoint" is not always true.** After downtime all missed timers start together and the lock decides the order, as `backup.md` says. A failed backup or a run with `--force` has the same effect. **Rule:** the docs say "normally", and the restore steps cover the other case.

### What the brief leaves open

These are defaults, chosen to fit the brief and the existing code.

- **G1. "Nothing is signed" counts per database.** A fault in one estate does not keep an intact ledger of another one from being signed. Otherwise one fault would leave all estates uncovered.
- **G2. A run that breaks off between the two renames** leaves a `.txt.sig` without its `.txt`. The next run would want the same number, and "never overwritten" would block it for good. **Rule:** a signature without its text is not a ledger checkpoint. It is ignored, and may be replaced when that number is written. A text without its signature is always a fault.
- **G3. `ssh-keygen -Y sign` can sign nothing and still end with 0.** Tried: if the `.sig` exists and stdin is closed, it asks, writes nothing and gives exit 0. So the exit code is no proof. Remove an own `.partial.sig` first, and rely on the check of the own signature.
- **G4. Testing the key.** `ssh-keygen -y -P '' -f KEY` with stdin closed fails for a key with a passphrase and does not ask (tried). `ssh-keygen` refuses modes 0644 and 0640 (tried), so "readable for others" includes the group. `.signers` missing or empty is the same kind of fault. `--verify` checks the key in the same way; otherwise the command named in the alert would not show the cause.
- **G5. The path of the key.** `env_value` removes spaces and would silently point to another file. Read it like `BACKUP_DIR`: an absolute path without spaces or quotes, otherwise exit 2. The line does not repeat the path, because it goes to the journal.
- **G6. Exit 1 only for a proven fault.** Everything unexpected in `ledger-check.sh` is 2, also a strange answer of the container, a number that is not higher than the newest, and a failed write. Any other exit code gets the general failure alert.
- **G7. Lines without a database,** such as a fault of the key or an unreadable list of databases, start with `ledger-check:`. The databases are listed as in `backup.sh`. A database or a folder with a name that `backup.sh` would refuse gives one line and exit 2 and is not used in a path or command.
- **G8. Input of `checkpoint`:** no lines is valid. Zeros in front, a number twice, or a hash that is not 64 small hex characters is not in the format; this is checked before the database is asked. An empty ledger without ledger checkpoints gives `Ledger intact: no records yet` and no stdout. Counts of one are singular, as in `verify`.
- **G9. The copy is in `ledger-checkpoints/<database>/` in the local folder.** Without `ledger-signers` neither this folder nor a further connection is made.
- **G10. The number of connections must not grow with the number of ledger checkpoints.** The script runs every 5 minutes and compares all of them, so one command on the server gives names and SHA-256 of all files, and only new ones are fetched. `sha256sum` or `shasum`, as in the rest of the script, because the test server on macOS is a Mac. A size limit of 4 KB per file is plenty: the text has 164 bytes and the signature 310 (tried).
- **G11. Many faults at once.** If a whole folder is gone, the log would get a line per file every 5 minutes. At most 10 lines per run, then `ledger: and N more`. Text and signature of one ledger checkpoint give one line. The notification is a fixed sentence without names.
- **G12. Moved checkpoints after a restore.** Everything in `.state/ledger-checkpoints` counts as a folder of a database, so the folder with date and note has to be **beside** it, on both computers. Server first: a copy that is moved away only on the second computer comes back with the next fetch.
- **G13. Order when setting up and when changing the key.** Server: `git pull`, build the image, key and `.env`, then the timers. An old image does not know `checkpoint` and gives exit 2. Change of the key: the new public key goes into `ledger-signers` on the second computer first, then the server starts to sign with it. Otherwise every new ledger checkpoint is a fault there.

### What was not tried

- The two attacks were not repeated on Postgres 17. Appendix A used 16, the stack and CI use 17, so the turned-around tests decide.
- The real container, Telegram, the timer and the changed scripts as a whole. The trials above cover single commands only.

### Acceptance

In the pull request: CI green with 0 skipped, both old gaps found by a test, every fault of the list shown by a test.

After the merge, by the maintainer: key made on the server, public key on the second computer, `ledger-daily --force` signs one ledger checkpoint per estate database, the second computer has both, a second run is silent, and a checkpoint changed on purpose in a **copy** of the folder gives exit 1.

## Appendix A: what was tried on 2026-12-30

Postgres 16 with all migrations, throwaway versions of the command (25 lines), the job (45 lines) and the copy (40 lines), OpenSSH 9.6 on Linux with Bash 5. **Not tried:** macOS with Bash 3.2, the real container, Telegram, the timer.

| Case | Result |
|---|---|
| last record and its event removed; the same with a decision after it | found |
| event changed and the whole chain built again | found, at every ledger checkpoint from there on |
| checkpoint edited, signature gone, other key, copied from another database | found, nothing signed |
| ledger table dropped, database renamed, container does not start | exit 2 |
| record written and removed before any checkpoint | not found, as expected |
| second computer: newest checkpoint or whole folder removed on the server | found |
| second computer: a checkpoint changed and **signed again with the real key** | found |
| second computer: old checkpoint under a new number, other key | refused |

The core of the signing:

```bash
ssh-keygen -q -t ed25519 -N '' -C '' -f "$KEY"
echo "agent-ops-ledger namespaces=\"agent-ops-ledger\" $(cat "$KEY.pub")" > "$KEY.signers"
ssh-keygen -Y sign -q -f "$KEY" -n agent-ops-ledger "$file"        # writes $file.sig
ssh-keygen -Y verify -f "$KEY.signers" -I agent-ops-ledger -n agent-ops-ledger -s "$file.sig" < "$file"
```

`ssh-keygen -Y sign` asks before it overwrites an existing `.sig`, so remove an own `.partial.sig` first and give it no terminal.
