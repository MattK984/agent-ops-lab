# PROJ-25: Daily backup and a tested restore (Q-2.5-09)
Source: issue #89 (written with /grill-with-docs + /to-spec)

## Problem Statement

The databases of this stack hold things nobody can create again: risk decisions, approvals, the audit trail and the shared memory. There is no backup. One broken disk, one wrong command that deletes the volume, or one lost server ends all of it, and nobody has ever tried to bring the data back.

## Solution

Every morning before the other jobs, the server writes one encrypted file with all databases and roles. A second computer fetches these files whenever it can reach the server. The server can't read the files it wrote and has no login to the copies.

A restore test puts a copy from the second computer into a throwaway Postgres and proves, table by table, that the content is the same. The real restore on a new server is a written procedure whose steps have been run.

## User Stories

**The daily backup**

1. As the maintainer, I want one backup every day, so that I lose at most one day.
2. As the maintainer, I want every database found at run time, so that a new automation is covered without a change here.
3. As the maintainer, I want the roles in the backup, so that rights and logins come back too.
4. As the maintainer, I want the backup before the first job of the day, so that I can undo a bad run.
5. As the maintainer, I want a consistent state although the approver may write at any time, so that dump and fingerprints belong together.
6. As the maintainer, I want an unfinished file to be recognisable by its name, so that I never trust half a backup.
7. As the maintainer, I want the newest 14 kept by number, so that the old ones stay if the job stops.
8. As the maintainer, I want nothing deleted before a new backup is complete, so that a failing job can't cost me the old ones.
9. As the maintainer, I want other files in the folder left alone, so that a wrong folder setting does no harm.
10. As the maintainer, I want one line with size, numbers and seconds, so that I see growth without seeing content.
11. As the maintainer, I want one clear line when a setting, `age` or Postgres is missing, so that I know what to fix.
12. As the maintainer, I want the same kill switch, lock, job log and failure alert as for the other jobs, so that I have nothing new to learn.
13. As the maintainer, I want the job skipped until I have set a key, so that a fresh clone sends no alerts.
14. As the maintainer, I want the weekly watch to know this job, so that a missing backup is noticed.

**Encryption**

15. As a security reviewer, I want the server to know only the public key, so that a stolen backup folder can't be read.
16. As a security reviewer, I want unencrypted dumps only in a private temporary folder that is always deleted, so that no readable copy stays behind.
17. As a security reviewer, I want `.env` left out, so that live keys are not copied to more places.
18. As the maintainer, I want to know how to change the key, so that a lost or leaked key is a routine.

**The copy outside**

19. As the maintainer, I want the second computer to fetch, so that somebody who breaks into the server finds no login to the copies.
20. As the maintainer, I want an unreachable server to be silent, so that I'm not bothered on the days my private network is off.
21. As the maintainer, I want all missed days fetched at the next connection, so that I need to connect only now and then.
22. As the maintainer, I want one notification after fetching, so that I know when I can switch the network off again.
23. As the maintainer, I want each file checked after the transfer without the private key, so that a damaged copy is noticed the same day.
24. As the maintainer, I want a refused login or an unknown host key reported, so that a real fault doesn't look like an unreachable server.
25. As the maintainer, I want a message when no computer has fetched for a week, so that the copies outside don't silently grow old.
26. As the maintainer, I want that message to say that the backup itself is fine, so that I do the right thing.
27. As the maintainer, I want to see the newest local backup and its age without a connection, so that I can check at any time.
28. As a security reviewer, I want file names from the server treated as data, so that a hostile name can't write elsewhere on my computer.
29. As a macOS user, I want the script to run with the tools that ship with the system, so that I have to install nothing for fetching.

**The restore**

30. As the maintainer, I want to test a restore with one command, so that I do it more than once.
31. As the maintainer, I want the test to start from the copy outside, so that it proves the copy and not only the original.
32. As the maintainer, I want the private key to stay on the computer that has it, so that testing doesn't weaken the encryption.
33. As the maintainer, I want every table compared by content, so that "restored" means more than "no error".
34. As the maintainer, I want to see the newest risk decision, so that I can recognise my own data.
35. As the maintainer, I want the append-only protection checked after the restore, so that the audit trail stays protected.
36. As the maintainer, I want the test unable to touch the live database, so that I can run it on the same server.
37. As the maintainer, I want an empty or cut-off archive to fail, so that the test can't pass on nothing.
38. As the maintainer after a total loss, I want the steps on one page with a list of what I must create again, so that I don't have to think under stress.
39. As a visitor of the repo, I want to read what the backup does not cover, so that I don't trust it too far.

## Implementation Decisions

"Why", "Terms", "Decisions", "What to build", "Tests", "Out of scope", "Acceptance" and both appendices are the maintainer's brief, word for word. The only additions are the pointers in bold brackets. Paths, names and numbers are given on purpose: they are part of the decision.

**Order of precedence:** the notes C1 to C15 and G1 to G12 in Further Notes, then the brief. **Read Further Notes before you start.** Where a note and the brief differ, the note comes from a comparison with the code at `80da52e`.

### Why

The databases hold things nobody can create again: risk decisions, approvals, the audit trail, the shared memory. The repo has no backup job. One broken disk, one wrong `docker volume rm` or one lost server ends all of it.

After this job, every day one encrypted file with all databases exists on the server and, soon after, on a second computer. A restore is a command that has been run, not a hope.

### Terms

- **Backup:** one file per day, `agent-ops-<UTC time>.tar.age`, with every database and all roles.
- **Fingerprint:** per table the number of rows and a sum of row hashes. Two tables with the same fingerprint have the same content. **[C13]**
- **Copy outside:** the same file on a second computer that fetches it.
- **Restore test:** a backup goes into a throwaway Postgres, and its fingerprints are compared with those taken during the backup.

### Decisions

- **The second computer fetches, the server never sends.** The server holds no login to the copies, so whoever breaks into it can't delete them. **[C8]**
- **The second computer reaches the server only now and then.** Its private network is switched on by hand, often not for days. Out of reach is the normal case, not an error. Whatever was missed is fetched together at the next connection.
- **Encrypted with `age` for a public key.** The server knows only the public key (`BACKUP_AGE_RECIPIENT`). The private key is never on the server, not even for the restore test.
- **All databases, found at run time.** The job asks Postgres which databases exist (all except templates and `postgres`). A new automation is covered without a change here. **[C7]**
- **Newest 14 are kept,** on the server and on the second computer, by number and not by age: if the job stops, the old ones stay. **[C8]**
- **The backup runs through `ops/run-job.sh`** with its kill switch, lock, job log and failure alert. Consequence, to be documented: with the schedule off there is no backup.
- **Shell, no new service.** No backup framework, no container of its own, no cloud account.
- **`.env` is not in the backup.** It holds live keys. The docs list what has to be created again after a total loss.

### What to build

#### 1. `ops/backup.sh`

Runs on the server. Needs `age` on the host. Appendix A is the version that was tried.

1. Refuse with one clear line if `BACKUP_AGE_RECIPIENT` is empty or does not start with `age1`, if `age` is missing, or if Postgres is not running. **[C7]**
2. In a private temporary folder (`umask 077`, always deleted, also after a failure): roles with `pg_dumpall --roles-only`, the list of databases, and per database a dump (`pg_dump -Fc`) plus its fingerprints.
   **Fingerprints and dump come from the same snapshot** (`pg_export_snapshot()`, `pg_dump --snapshot`), because the approver can write at any time. **[G3, G4]**
3. Pack with `tar`, encrypt with `age -r`, write to `<name>.partial`, rename at the very end. A file without `.partial` is always complete. **[G1, G2]**
4. Next to it `<name>.sha256`, so the second computer can check the transfer without the private key.
5. Delete the oldest complete backups above 14, and `.partial` files of earlier runs. Only after a new backup is complete, only files that match the full name pattern, only in the backup folder.
6. Print one line: name, size, number of databases and tables, seconds. No table names, no content.

Folder: `BACKUP_DIR`, default `$REPO_DIR/.state/backups`, mode 700. `.state/` is already ignored by git. **[C5]**

Exit codes: 0 done · 1 refused or failed · 4 the backup is fine, but the copy outside is too old (section 3). **[C4]**

#### 2. The job and its timer

- `ops/run-job.sh`: new job `backup-daily`. It runs `ops/backup.sh` on the host, not a container. Skipped as `not-configured` while `BACKUP_AGE_RECIPIENT` is empty. **[G7]**
- The failure message for exit code 4 of this job says `The backup is fine, but no other computer has fetched one for <n> days. Connect your second computer to the server once`. Every other failure keeps today's text. **[C14]**
- `ops/systemd/agent-ops-backup-daily.timer`: `*-*-* 05:45:00 Europe/Berlin`, `Persistent=true`, before the first job of the day, so that a bad run can be undone. Add it to `ops/install-timers.sh`. **[C10, G10]**
- `cve_triage/watch.py`: add `backup-daily` (05:45, every day) to the plan. The existing test compares the plan with the timer files. Document that the first weekly report after the installation can list days before it as "did not start". **[C9]**

#### 3. `ops/fetch-backups.sh`: the copy outside

Runs on the second computer, a Mac. **It must work with the Bash 3.2 and the BSD tools of macOS:** no `declare -A`, no `${x,,}`, no `mapfile`, no GNU-only options, `shasum -a 256` where `sha256sum` is missing.

- `ops/fetch-backups.sh <ssh target> [<repo folder on the server>] [<local folder>]`, defaults `/opt/agent-ops` and `~/Backups/agent-ops`. The folder is outside Desktop and Documents, because macOS does not let background jobs read those. The script must not depend on other files of the repo, so that it can be copied there. **[C5]**
- Connects with `BatchMode=yes` and a connect timeout of 5 seconds: it never waits for input.
- **Server out of reach (name not found, timeout, no route): exit 0 without output.** A refused login or an unknown host key is an error with one clear line, exit 1. A lock prevents two runs at the same time. **[G7, G8]**
- A connection that ends in the middle leaves only a `.partial` file. The next run starts that file again.
- After fetching something it shows one macOS notification, `<n> backups fetched`, so the person knows that the private network can be switched off again. `--status` prints the newest local backup and its age, without a connection.
- Fetches every complete backup it does not have, to `.partial`, compares the checksum, then renames. A wrong checksum: delete the partial file, one clear line, exit 1. **[G1, G9]**
- File names from the server are data: accept only the exact pattern of a backup name.
- After a check of all files it creates or touches `.state/backup-fetched` in the repo folder on the server. This is the only thing it changes there. **[G9]**
- Keeps the newest 14 locally. It deletes nothing if the server lists no backup. **[C8]**
- `ops/launchd/agent-ops.fetch-backups.plist`, a template for a launchd agent: every 5 minutes and at login. **[C3, G10]**

`ops/backup.sh` compares the time of `.state/backup-fetched` with `BACKUP_FETCH_MAX_DAYS` (default 7, 0 switches the check off). Without that file, the oldest backup counts. Too old: exit 4, after the new backup is complete. **[C6, C14]**

#### 4. `ops/restore-test.sh`

Reads a **decrypted** archive on stdin, so the private key stays on the computer that has it:

```bash
age -d -i <key file> <backup file> | ssh <server> /opt/agent-ops/ops/restore-test.sh
```

This also proves that the copy outside works, because it starts from that copy.

- Starts a throwaway Postgres: the image named in `compose.yaml`, a random container name, `--network none`, memory and CPU limits, own anonymous volume, no port. Removes container, volume and temporary files at the end, also after a failure or Ctrl-C. **[G5]**
- Takes the job lock, so that it never runs next to a job; gives up after 60 seconds with one line. **[G7]**
- **Never connects to the live database.** It may not call `docker compose exec`.
- Archive members are data: accept only the expected names, database names as `^[a-z][a-z0-9_]{0,62}$`. **[C7, G2]**
- Restores the roles, then each database with `pg_restore --create --exit-on-error`, and compares all fingerprints.
- Prints one line per database (`agent_ops_docs: 7 tables, 1,204 rows, same`), the newest risk decision per CVE database (id, CVE, asset, end date; no person's name, no free text), and the seconds. **[C15]**
- Checks one protection after the restore: the append-only trigger of `docs.documents` still refuses a DELETE, if that table exists and has rows. **[G6]**
- Exit 0 only if every table is the same. An empty or cut-off archive is a failure, never "0 tables, same". **[G2]**

#### 5. Docs

- New `docs/backup.md`: what is saved and what is not (`.env`, the files in the inbox folder, the job log), set-up on both computers, the restore test, **a real restore on a new server step by step** (Appendix B), what to create again after a total loss, how to change the key, limits. **[C12, G12]**
- `README.md` (folder table, guardrails, jobs), `docs/cve-triage/scheduling.md`, `docs/watch.md`, `.env.example` (`BACKUP_AGE_RECIPIENT`, `BACKUP_DIR`, `BACKUP_FETCH_MAX_DAYS`), `GLOSSARY.md` (the four terms above). **[C4, C9, C13]**
- `CODING_STANDARDS.md`: rule 7 gets one sentence: the private backup key never reaches the server. **[C3]**

### Acceptance

In the pull request: the round trip above, shown with its output. **[C1]**

After the merge, by the maintainer: `age` installed, key made on the second computer and stored in a password manager, one real backup, fetched by the second computer, one restore test from that copy with every table the same and the newest risk decision shown, the seconds in the quest log, one forced failure that arrives in Telegram, both timers active.

## Testing Decisions

A good test here checks what a person would see: files in a folder, the printed lines, the exit code, the message, the restored rows. It doesn't check private functions. Expected values are exact (`CODING_STANDARDS.md` no. 10), the offline tests use no network (no. 9), and the failing test comes first (no. 8).

**The seams that exist are enough:**

1. **The scripts in `ops/`,** called as commands with stand-ins for the programs they start. Almost every rule is tested here.
2. **The plan of the weekly watch,** in its existing test against the timer files.
3. **A real Postgres in Docker,** for the round trip and the real restore. The three scripts are called exactly as a person calls them.

Prior art: `ops/tests/test_run_job.sh` and `ops/tests/test_watch_signals.sh` for the first, `test_watch.py` for the second, the template's `check_demo.sh` with its CI jobs for the third.

The tests, from the brief, word for word: **[C1, C2, G11]**

- Offline shell tests in `ops/tests/`, with stand-ins for `docker`, `ssh` and `curl`, in the style of the existing ones: refusals; a failed dump leaves no complete file and deletes no old one; 15 backups become 14; foreign files in the folder survive; exit 4 and its message on both sides of the limit; not configured is skipped; temporary files are gone after a failure.
- Fetch: a wrong checksum, a broken transfer, a hostile file name (`../x`, spaces, a leading dash), server without backups, nothing new to fetch, server out of reach (exit 0, silent), login refused (exit 1), several missed days fetched in one run.
- **One real round trip against Postgres** (image from `compose.yaml`): all schemas applied, some rows, backup, restore test passes. Then one changed row in the archive's fingerprints: the restore test fails and names the database. Then a truncated archive: fails.
- The real restore of Appendix B on a volume that `db/init` has already filled.
- If a workflow file is needed for the round trip, put it into `ci/` and say so in the pull request; the maintainer moves it.
- No test uses a real key. Keys are made with `age-keygen` during the test.

## Out of Scope

- Cloud storage, continuous archiving, replicas. Backing up `.env`.
- Automatic restore into the live database. The real restore is a documented procedure for a person.
- Other stacks on the same server.
- `.github/`, `.factory/`. The factory installs no timer and touches no live database.

## Further Notes

The brief was compared with the code at `80da52e` by reading. The two appendices were tried by the maintainer and were not repeated for this spec. One thing was tried here: an archive cut exactly between two members (G2).

### Where the brief and the code disagree

**C1. The factory can't show the round trip.** Acceptance asks for it with its output in the pull request, but the factory's container has no Docker (see the QA reports of PROJ-16, 20, 21 and 22).
→ The round trip is a script in `ops/tests/`, started by a draft workflow `ci/backup.yml`. The factory runs what it can without Docker and says in the pull request what was not shown. The maintainer moves the workflow on the pull request's branch; its green run with the output is the acceptance, **before** the merge. It is a workflow of its own, because a test allows exactly five jobs in `ci.yml`.

**C2. The offline tests can't make keys in the CI, and the CI never sees macOS.** The `shell` job runs only `ops/tests/test_run_job.sh`, on Linux, and doesn't install `age`. The brief's list of stand-ins has no `age`.
→ The scripts take `AGE`, `SSH` and `OSASCRIPT` from the environment, like `DOCKER` and `CURL` today. Offline tests use stand-ins for them and are started from `test_run_job.sh`. Real keys from `age-keygen` are used only in the round trip. The fetch test must also run alone on macOS, without `flock` and GNU tools; `ci/backup.yml` runs it with `/bin/bash` on a macOS runner.

**C3. The launchd agent breaks rule 6 of `CODING_STANDARDS.md`.** The rule allows no timer or background loop around `ops/run-job.sh`, with two named exceptions. The brief changes only rule 7.
→ Rule 6 gets the third exception: the copy outside runs on another computer, only reads backups, and is not stopped by the kill switch.

**C4. Exit code 4 already has a meaning, and the watch calls it a failure.** `scheduling.md` explains 4 as "the backlog pass failed". The job log gets `result=failed exit=4`, so the weekly report, and its public issue if somebody creates it, says `backup-daily failed on <day> (exit 4)` although the backup is fine.
→ Keep the code and the watch as they are. The exit code table names both meanings, and `docs/watch.md` and `docs/backup.md` explain this line.

**C5. The second computer doesn't know `BACKUP_DIR`.** `fetch-backups.sh` gets the repo folder only. With another `BACKUP_DIR` it would find no backup.
→ `ops/backup.sh --dir` prints the folder and changes nothing. The fetch script calls it on the server and accepts only an absolute path. `BACKUP_DIR` itself must be absolute and without spaces, because the `.env` reader of the scripts removes them; anything else is refused.

**C6. A limit of 14 days or more never fires before the first fetch.** Without `.state/backup-fetched` the oldest backup counts, and with 14 daily backups that one is at most about 13 days old.
→ Keep the rule. `.env.example` and `docs/backup.md` say that values above 13 work only after the first fetch.

**C7. "All databases" and the name pattern of the restore test exclude each other.** A database with a name like `My-Data` would be saved every day and refused at the restore. And with `POSTGRES_DB=postgres`, which Compose allows, the main database would be left out without a word.
→ The backup checks names with the same pattern and fails with one line that names the database. It also fails if the database `postgres` contains tables of its own.

**C8. The server can't delete the copies, but it can push them out.** The second computer keeps the newest 14 by number. Somebody who controls the server can offer 14 newer files with valid names and checksums, and the real copies are deleted. Without the private key the second computer can't tell.
→ Keep the 14. Names more than one day in the future are refused with one line and exit 1, and nothing is deleted in that run. `docs/backup.md` names the remaining risk and recommends a copy now and then in a place that no script cleans up.

**C9. The plan has more places than the brief lists.** One more daily job makes 35 slots a week instead of 28. `test_watch.py` has the numbers 27 and 28 in many places, `docs/watch.md` in one. The plan ships in the image of the CVE triage, while the timer is installed on the host.
→ Change these numbers. The docs give the order: `git pull`, `docker compose build cve-triage`, `sudo ops/install-timers.sh`. A new image without the timer reports `backup-daily did not start` for every day.

**C10. "Before the first job of the day" is not guaranteed after downtime.** With `Persistent=true` all missed timers start together after a reboot, and the lock decides the order.
→ Accept it and name it in the limits.

**C11. The server has four schemas, not five.** `cve`, `docs`, `news` and `hive` are in five databases, because each estate has its own `cve`. The fifth schema in the repo, `intake`, belongs to the document intake template, which never runs on the server.
→ The round trip uses five databases: the main one, a second estate, documents, news and shared memory. `docs/backup.md` says that the template is not covered.

**C12. Appendix B needs more preparation than its first step says.**
- `ops/schedule.sh off` stops approver and MCP server, but not the dashboard, and an open connection makes `--clean --create` fail. → The procedure also has `ops/dashboard.sh down` and a check that only Postgres runs.
- Compose starts nothing without `POSTGRES_USER`, `POSTGRES_PASSWORD`, `CVE_AGENT_USER` and `CVE_AGENT_PASSWORD`, not even Postgres. → A new `.env` with these comes first.
- `roles.sql` also sets the owner's password to the one of the backup. → The docs say so. Commands inside the container go on working, because they need no password there.

**C13. "Fingerprint" is taken.** In the CVE triage it is the stored state of a pair that decides about a new assessment.
→ The glossary entry is **Fingerprint (backup)** and names the other one under _Avoid_.

**C14. `ops/run-job.sh` can't know `<n>`.** The failure alert gets only the exit code and the seconds.
→ `ops/backup.sh --fetch-age` prints the whole days since the last fetch, by the same rule as the check, and changes nothing. The alert uses it. Too old means more than `BACKUP_FETCH_MAX_DAYS` times 24 hours. The text starts with `⚠️ agent-ops job backup-daily on <host>: `, then the brief's sentence.

**C15. Not every decision event is a risk decision.** `cve.finding_events` also stores approvals of analyses as decisions, and `cve.current_decisions` has the newest one per pair, not overall.
→ Newest risk decision: the highest id with the reason `risk_accepted` or `acceptance_revoked`. A revocation has no end date and is shown as `revoked`. Without any: `no risk decision`.

### What the brief leaves open

**G1. Names and order of writing.** The name is `agent-ops-YYYYMMDDTHHMMSSZ.tar.age`. "Newest" and "oldest" go by the time in the name, never by the file's date. The `.sha256` file is written before the final rename, so a complete backup always has one. It contains the 64 hex digits and the final file name. Deleting a backup deletes its `.sha256` too. A backup without one is not fetched yet.

**G2. The archive starts with a list.** Its first member lists all databases of the backup. `tar` reports no error for an archive that was cut exactly between two members (tried with the tar of macOS). The restore test therefore fails if a listed member is missing, if a member is not listed, or if the list is empty.

**G3. One source for the fingerprints.** The SQL of Appendix A is one file in `ops/`, used by backup, restore test and step 4 of Appendix B. `docs/backup.md` has the command for that step.

**G4. Output of psql in the dump.** psql prints `BEGIN` and `SET` to stdout unless it is quiet, and the dump goes there too. Use `-X -q -At` and `ON_ERROR_STOP`.

**G5. The throwaway Postgres.**
- Its superuser has a name that is not in the backup, otherwise restoring the roles gives an error. No error is accepted here.
- The image starts a temporary server first, which answers only on the socket. Wait for `127.0.0.1` inside the container, not for the socket.
- Docker gives a container 64 MB of shared memory. Building the vector index in parallel can need more once there is enough data. Set a larger `--shm-size` or switch parallel index builds off. (This follows from how pgvector works and was not tried.)

**G6. The protection check.** Only the trigger's own message counts, `docs.documents is append-only (DELETE blocked)`. A foreign key would refuse many deletes as well. The attempt runs in a transaction that is always rolled back.

**G7. Locks.** `ops/backup.sh` takes no lock itself; the way to start it by hand is `ops/run-job.sh backup-daily --force`. The restore test must run as the user of the jobs, because the lock file belongs to that user. macOS has no `flock`: the fetch script uses a folder made with `mkdir` and removes it if the process that made it is gone.

**G8. Errors of ssh.** ssh ends with 255 for every fault of its own, so the text decides. Only the cases in the brief are silent; everything else, also `Connection refused`, is one line and exit 1. If the network goes away during a transfer, ssh would wait for a long time: set `ServerAliveInterval` and `ServerAliveCountMax`. A broken transfer is one line and exit 1.

**G9. What is fetched.** Only backups that would be among the newest 14 on the second computer. Otherwise a server with older files would have them fetched and deleted again every 5 minutes. `.state/backup-fetched` is also touched if there was nothing new, but not if the server lists no backup or a check failed.

**G10. Small places.** New scripts need the executable bit in git and a place in the `chmod` line of `ops/install-timers.sh`. launchd expands no `~`, so the plist has placeholders as the systemd unit has, and the docs show how to fill them in. launchd can't type a passphrase, so the docs explain which ssh key works. `docs/stack.md` names `age`.

**G11. The round trip never meets the real stack.** `compose.yaml` fixes the project name `agent-ops`. The test sets its own project name, `.env`, lock file and folders, refuses to run with the project `agent-ops`, and removes only what it created.

**G12. Limits,** for `docs/backup.md`:

- Each database is consistent in itself. They are dumped one after the other, so the shared memory can know something newer than its source, or the other way round.
- With the schedule off there is no backup and no message about it.
- A fingerprint covers the rows of ordinary tables. Views, functions, rights and sequences are restored, but not compared.
- A process that is killed hard can leave its temporary folder behind.
- The checksum shows a broken transfer, not a forged file.
- Without the private key every backup is worthless.

### Appendix A: tried on 2026-12-29 with Postgres 17 (all five schemas of this repo)

Fingerprints, run as a psql script. The settings make the text form of a row independent of the server's configuration:

```sql
SET TimeZone='UTC'; SET DateStyle='ISO, YMD'; SET IntervalStyle='postgres'; SET extra_float_digits=1; SET search_path=pg_catalog;
SELECT format('SELECT %L, count(*), coalesce(sum(hashtextextended(t::text, 0)::numeric), 0) FROM %I.%I t',
              n.nspname || '.' || c.relname, n.nspname, c.relname)
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind = 'r' AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_'
 ORDER BY 1 \gexec
```

Dump from the same snapshot, one psql session per database. The dump goes to stdout, the fingerprints to stderr:

```
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT pg_export_snapshot() AS snap \gset
\setenv SNAP :snap
\o /dev/stderr
<fingerprints>
\o
\! exec pg_dump -U "$POSTGRES_USER" -Fc --snapshot="$SNAP" -d <database>
\if :SHELL_ERROR
\warn dump failed
SELECT 1/0;
\endif
COMMIT;
```

Results: five databases restored with the same fingerprints, in 3 to 4 seconds with almost no data; roles, `CONNECT` rights and grants came back (they need `--create` and the roles first); a failing `pg_dump` ended with exit code 3 and left no file; a truncated file was refused by `age`.
Warnings on stderr must not end up among the fingerprints: give their lines a fixed prefix and take only those.

### Appendix B: the real restore, tried on a volume that `db/init` had already filled

1. Schedule off, approver and MCP server stopped, only Postgres running. The same `POSTGRES_USER` as before.
2. `roles.sql` first. Exactly one error is expected: the owner role already exists.
3. Per database `pg_restore -d postgres --clean --if-exists --create --exit-on-error`. `--clean` is needed because `db/init` has already created a schema in the main database.
4. Compare the fingerprints. Role passwords are those of the backup; without the old `.env`, set new ones with `\password` and never by running a migration again.

