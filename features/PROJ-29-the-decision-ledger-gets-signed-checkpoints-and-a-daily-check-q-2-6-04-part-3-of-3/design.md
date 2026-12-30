# Design: PROJ-29 The decision ledger gets signed checkpoints and a daily check

**Spec:** [spec.md](spec.md) · **Issue:** #107

## A) Component structure

```
Server
+-- job `ledger-daily`, 05:30 Europe/Berlin, through ops/run-job.sh (kill switch, lock, own Telegram texts)
|   +-- ops/ledger-check.sh, on the host
|       +-- 1. The signing key: there, private, without a passphrase, and known to the public keys beside it
|       +-- 2. Which databases: those with finding events, and those with a folder of ledger checkpoints
|       +-- 3. Per database: name, content and signature of every ledger checkpoint
|       +-- 4. Per database: the container compares the good ones with the ledger
|       +-- 5. Per database: if all of it was right and there is a new record, write and sign one ledger checkpoint
+-- `python -m cve_triage.ledger checkpoint`, in the container: numbers and hashes in, verdict and line to sign out
Second computer
+-- ops/fetch-backups.sh
    +-- backups, as before
    +-- ledger checkpoints: compare all, take new ones with a valid signature, notify once in 24 hours
Weekly watch: knows the new job
```

## B) Data model

A **ledger checkpoint** is a text of five lines (format, database, number, hash, time of signing) and a signature file
beside it. It lies in a folder per database on the server, outside the database, and as a copy on the second computer. It is
written once and never changed or deleted by a program. Nothing is stored in the database, so there is no migration.

The second computer also keeps the public keys (put there by hand) and the time of its last notification.

## C) Technical decisions

- **The container judges, the host signs.** The container knows the ledger but no key. The host knows the key and treats the
  answer of the container as data: a number and a hash, nothing else.
- **"Broken" needs proof.** Only a bad ledger checkpoint or the sentence `Ledger broken` counts as broken. Whatever else goes
  wrong, also in the script itself, is "not checked", so a Docker fault never looks like an attack.
- **Every database is judged alone.** A fault in one neither hides behind a good one nor keeps a good one from being signed.
- **The key is tried before the databases are asked.** One made-up text is signed and checked in memory. So a wrong file with
  public keys is a fault of the key, and not a false alarm for every ledger checkpoint.
- **Signature first, text last.** Only the text makes a ledger checkpoint, so a run that breaks off leaves nothing that counts.
- **The backup part runs on its own inside the fetch script.** However it ends, the comparison follows once the server has
  answered. Its messages and its result stay as they are.
- **Two connections for ledger checkpoints at most:** one for the checksums of all files, one for all new files together.

## D) Dependencies

None. `ssh-keygen` is on the server and on macOS already.

## E) Backend needed?

Yes: one more read-only command in the existing image, one script and one timer on the host. No new service or login.

## Decision Log

- **All new ledger checkpoints come in one connection** | **Alternative:** one connection per file | **Trade-off:** the files are
  sent as one line of text each and unpacked here, but the number of connections stays the same after a long absence, too
  (2026-12-30)
- **A server that answers but gives no list is a fault with a notification** | **Alternative:** only a line in the log |
  **Trade-off:** otherwise a server under foreign control could switch off the comparison unseen. A broken connection stays
  one line without a notification, as C6 says (2026-12-30)
- **A key fault stops before any database** | **Alternative:** check the ledgers without signatures | **Trade-off:** without the
  public keys no ledger checkpoint can be judged (2026-12-30)
- **Two runs that sign at the same time are refused** | **Alternative:** rely on the job lock alone | **Trade-off:** text and
  signature of different runs would be a lasting fault, and the script can be started by hand without the job (2026-12-30)

## Umsetzung

Built as planned. Details that came up on the way:

- `ops/ledger-check.sh` ends with 2 on every way out that nobody thought of, and with 1 only if a fault was proven before.
- The backup part of `ops/fetch-backups.sh` is one function in a subshell. Its lines are only indented; the list of changes is
  short with `git diff -w`.
- The answer to the first contact decides between "out of reach" and "the server has answered". An answer that is only an error
  counts too, so a server that can't name its backup folder is still compared.
- A database whose folder of ledger checkpoints is left, but which is gone, gets a line of its own and no container is started.
