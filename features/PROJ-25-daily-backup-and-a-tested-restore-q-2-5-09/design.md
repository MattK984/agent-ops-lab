# Design: PROJ-25 Daily backup and a tested restore (Q-2.5-09)

**Spec:** [spec.md](spec.md)

There is no page. The feature is three commands for a person, one daily job, and one page of instructions.

## A) Components

```
Server
+-- 05:45 timer
|   +-- Job runner (kill switch, lock, job log, failure alert: as today)
|       +-- Backup command
|           +-- 1. Refuse early: key, age, Postgres, folder
|           +-- 2. Collect in a private temporary folder: roles, list of databases, per database dump + fingerprints
|           +-- 3. Pack, encrypt, write the checksum, give the final name
|           +-- 4. Delete old backups above 14
|           +-- 5. Is the copy outside too old?
+-- Restore test (reads a decrypted backup from a person's computer)
    +-- throwaway Postgres without network: restore, compare, check the protection, remove everything

Second computer (a Mac)
+-- launchd, every 5 minutes
    +-- Fetch command: list, fetch what is missing, check, rename, tell the server
```

## B) Data model

No table changes. A backup is one file per day. Decrypted, it holds the list of its databases first, then the roles, then
for each database a dump and its fingerprints. Next to the file lies its checksum. The server also has one empty marker
file, whose date says when a computer has fetched last. At most 14 backups are kept on each side.

## C) Technical decisions

- **Dump and fingerprints come from the same moment.** The approver can write at any time; without a shared snapshot, a
  good backup would sometimes look damaged.
- **One file defines the fingerprint,** used by the backup, the restore test and the real restore by hand.
- **The restore test compares the members of the archive with its own list.** An archive that was cut exactly between two
  parts gives no error by itself.
- **The restore test never writes a file under a name from the archive.** Each part is read as a stream.
- **The commands of the real restore are in the docs only once.** The round trip reads them from the page and runs them,
  so the page can't drift away from what was tested.
- **The fetch command is one file without help from the rest of the repo,** and uses only what macOS ships.
- **The text of ssh decides** whether a server is out of reach (silent) or something is wrong (one line). A refused login
  is looked for first.

## D) Dependencies

- `age` on the server and in the CI: encrypts for a public key. No new package in any image.

## E) Backend needed?

No new service and no migration. Scripts on the host, one timer, one entry in the plan of the weekly watch.

## Decision Log

- **The round trip runs on a copy of the repo with its own project and network name** | **Alternative:** the project name
  only | **Trade-off:** the network has a fixed name in the Compose file, so two projects would share it (2026-12-29)
- **The whole row is hashed, also if a table has a column with the name of the alias** | **Alternative:** the text of the
  appendix as it is | **Trade-off:** one character more; otherwise such a table would be compared by one column only (2026-12-29)
- **The newest backup is never deleted, even if older names lie in the future** | **Alternative:** strictly by name |
  **Trade-off:** a wrong clock can't make a job delete its own result (2026-12-29)
- **After any failed check the second computer deletes nothing** | **Alternative:** clean up anyway | **Trade-off:** more
  than 14 files for some days (2026-12-29)
- **"Network is unreachable" counts as "no route"** | **Alternative:** report it | **Trade-off:** a computer without any
  network would write a line every 5 minutes (2026-12-29)
- **A server that lists no backup gives one line and exit 0** | **Alternative:** silent, or an error | **Trade-off:** the
  spec names only that nothing is deleted; the message after 7 days still comes (2026-12-29)

## Umsetzung

Built as planned. The factory has no Docker: the round trip ran here with a stand-in for `docker` on real Postgres 17
processes, see [qa-report.md](qa-report.md). The draft workflow is `ci/backup.yml`.
