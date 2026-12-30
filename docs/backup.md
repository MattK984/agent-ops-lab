# Backup and restore (PROJ-25)

The databases hold things nobody can create again: risk decisions, approvals, the audit trail, the shared memory.
Every day at 05:45 Europe/Berlin, before the first job, the server writes **one encrypted file** with all databases and
roles. A **second computer** fetches it whenever it can reach the server. A **restore test** puts such a copy into a
throwaway Postgres and proves, table by table, that the content is the same.

- The server knows only the public key. It can't read its own backups, and it has no login to the copies.
- The newest 14 are kept on both computers, by number and not by age: if the job stops, the old ones stay.
- A file without `.partial` in its name is always complete.

| Saved | Not saved |
|---|---|
| every database, found at run time (today up to five: main, a second estate, documents, news, shared memory) | `.env`: it holds live keys. [What to create again](#what-to-create-again-after-a-total-loss) |
| all roles with their rights and hashed passwords | the files in the inbox folder of the document triage (their text is in the database) |
| | the job log and the journal |
| | the signed [ledger checkpoints](cve-triage/ledger.md#signed-checkpoints) and the key that signs them. The second computer has a copy of the ledger checkpoints, not of the key |
| | the [document intake template](../templates/document-intake/README.md): it never runs on the server and has its own database |

A database whose name the restore test would refuse (allowed: `a-z`, `0-9` and `_`, starting with a letter), or tables in
the database `postgres`, stop the backup with one line. Nothing is left out without a word.

## Set it up

### 1. The key, on the second computer

```bash
brew install age                          # only for the key and for restores; fetching needs nothing
mkdir -p ~/.config/agent-ops && chmod 700 ~/.config/agent-ops
age-keygen -pq=false -o ~/.config/agent-ops/backup.key    # prints the public key: age1...
```

`-pq=false` makes a classic key of 62 characters. Since 1.4, `age-keygen` makes a post-quantum key (`age1pq1...`) by
default, and the `age` of Ubuntu 26.04 (1.2.1) can't encrypt for it: the backup then stops with `age does not accept the
key`. An older `age-keygen` doesn't know the option and needs none. When decrypting, a new `age` warns about future
quantum computers; that is expected.

Put the content of `backup.key` into a password manager now. **Without the private key every backup is worthless, and
nobody can make it again.** It never goes to the server, not even for a restore.

### 2. The server

```bash
sudo apt install age
cd /opt/agent-ops && git pull
# in .env: BACKUP_AGE_RECIPIENT=age1...        (the public key)
docker compose build cve-triage                # the weekly watch gets to know the new job
sudo ops/install-timers.sh                     # adds the timer
ops/run-job.sh backup-daily --force            # one real backup now
```

Keep this order. A new image without the timer reports `backup-daily did not start` for every day.

| Setting in `.env` | Meaning |
|---|---|
| `BACKUP_AGE_RECIPIENT` | the public key. Empty: the job is skipped as `not-configured` |
| `BACKUP_DIR` | folder for the backups, an absolute path without spaces. Empty: `.state/backups` in the repo folder. It gets mode 700 |
| `BACKUP_FETCH_MAX_DAYS` | a message comes if no computer has fetched for more than this many days. Default 7, `0` switches it off. Before the first fetch the oldest backup counts, and with 14 daily backups that one is at most about 13 days old: **values above 13 work only after the first fetch** |

### 3. The second computer, a Mac

`fetch-backups.sh` needs no other file of the repo. Copy it to the folder of the backups. That folder is outside Desktop
and Documents, because macOS does not let background jobs read those.

```bash
mkdir -p ~/Backups/agent-ops
cp ops/fetch-backups.sh ~/Backups/agent-ops/
ssh me@my-server true                                    # once, to check and accept the host key
~/Backups/agent-ops/fetch-backups.sh me@my-server        # fetches everything that is missing
~/Backups/agent-ops/fetch-backups.sh --status            # newest local backup and ledger checkpoints, without a connection
```

The login on the server must be the user of the jobs, because the backups are readable by that user only. After a
`git pull` that changes the script, copy it again.

The same script also keeps the signed ledger checkpoints of the decision ledger. That starts when the file
`ledger-signers` is in this folder: [set-up](cve-triage/ledger.md#set-it-up-on-the-second-computer). Without it only backups are
fetched. A fault of the ledger checkpoints never stops the backups, and the comparison runs also if the backups have a
fault. The [messages](cve-triage/ledger.md#messages-of-the-second-computer) start with `ledger:`.

Then let launchd start it every 5 minutes and at login:

```bash
sed -e "s#@HOME@#$HOME#g" -e "s#@SSH_TARGET@#me@my-server#g" ops/launchd/agent-ops.fetch-backups.plist \
  > ~/Library/LaunchAgents/agent-ops.fetch-backups.plist
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/agent-ops.fetch-backups.plist
# to remove it: launchctl bootout "gui/$(id -u)/agent-ops.fetch-backups"
```

If the repo on the server is not in `/opt/agent-ops`, change that line in the plist too.

**Which ssh key works:** launchd can't type a passphrase. Either use a key whose passphrase is in the macOS keychain
(`ssh-add --apple-use-keychain ~/.ssh/<key>`, and `UseKeychain yes` for this host in `~/.ssh/config`), or a key of its
own without a passphrase. The line of such a key in `authorized_keys` on the server can start with `restrict`, which
switches off forwarding and terminals.

- **Server out of reach** (name not found, timeout, no route): exit 0 without output. That is the normal case.
- **Every other fault** is one line in `~/Library/Logs/agent-ops-fetch-backups.log` and exit 1: refused login, unknown host
  key, refused connection, broken transfer, wrong checksum.
- After fetching, one notification says `<n> backups fetched`. Then the private network can be switched off again.
- If everything was right, the script touches `.state/backup-fetched` on the server. It changes nothing else there.

## Every day

| Command | What it does |
|---|---|
| `ops/run-job.sh backup-daily --force` | a backup now, also while the schedule is off, with the job lock |
| `ops/backup.sh --dir` | prints the folder of the backups |
| `ops/backup.sh --fetch-age` | whole days since another computer has fetched |
| `fetch-backups.sh --status` | on the second computer: newest local backup and its age, and the newest ledger checkpoint per database |

| Exit code of `ops/backup.sh` | Meaning |
|---|---|
| 0 | done, one line with name, size, number of databases and tables, seconds |
| 1 | refused or failed; one line says why. No old backup was deleted |
| 4 | **the backup is fine**, but no other computer has fetched one for too long. Connect the second computer once |

After exit code 4 the job log says `failed`, so the [weekly watch report](watch.md) lists
`backup-daily failed on <day> (exit 4)`. In the CVE triage the same code means a failed backlog pass
([exit codes](cve-triage/scheduling.md#exit-codes)).

## Test a restore

On the computer that has the private key, with a copy that it has fetched:

```bash
f=$(ls ~/Backups/agent-ops/agent-ops-*.tar.age | tail -n 1)
age -d -i ~/.config/agent-ops/backup.key "$f" | ssh me@my-server /opt/agent-ops/ops/restore-test.sh
```

Log in as the user of the jobs: the job lock belongs to that user. The test starts a throwaway Postgres without a network,
restores everything into it, compares and removes it. It never connects to the live database. While it runs, the
decrypted backup is in a private temporary folder on the server, and is deleted at the end.

```
agent_ops: 9 tables, 303 rows, same
agent_ops: newest risk decision #1, CVE-2026-0001 on hmi-01, accepted until 2027-03-31
agent_ops_docs: 7 tables, 42 rows, same
agent_ops_docs: append-only protection works, docs.documents refuses a DELETE
...
restore test passed: 5 databases, 35 tables, 4 s
```

Do you recognise the newest risk decision? Then it is your data, and not an old or empty copy. Exit code 0 means that every
table is the same. A changed table, an empty archive or one that was cut off ends with exit code 1.

## The real restore on a new server

For a person, step by step. `ops/tests/check_backup.sh` runs the commands of steps 4 to 6 on every pull request, on a volume
that `db/init` has already filled.

1. **Prepare.** Install Docker, clone the repo to `/opt/agent-ops`, create `.env` from `.env.example` with `chmod 600`.
   Compose starts nothing without `POSTGRES_USER`, `POSTGRES_PASSWORD`, `CVE_AGENT_USER` and `CVE_AGENT_PASSWORD`.
   **`POSTGRES_USER` and `POSTGRES_DB` must be the same as before.** Leave `AGENT_OPS_SCHEDULE=off`.
2. **Only Postgres may run,** because an open connection stops the restore:

   ```bash
   cd /opt/agent-ops
   ops/schedule.sh off                       # also stops the approver and the MCP server
   ops/dashboard.sh down
   docker compose up -d --wait postgres
   docker compose --profile '*' ps           # only postgres
   ```

3. **Bring the decrypted backup,** from the computer with the private key:

   ```bash
   age -d -i ~/.config/agent-ops/backup.key <backup file> |
     ssh me@my-server 'mkdir -m 700 /opt/agent-ops/restore && tar -xf - -C /opt/agent-ops/restore'
   ```

4. **The roles first.** Exactly one error is expected: `role "<POSTGRES_USER>" already exists`.

<!-- check_backup.sh: roles -->
```bash
docker compose exec -T postgres sh -c 'psql -X -q -U "$POSTGRES_USER" -d postgres' < restore/roles.sql
```

5. **Every database.** `--clean` is needed because `db/init` has already created a schema in the main database. It
   replaces what is there, so check once more that you are on the new server.

<!-- check_backup.sh: databases -->
```bash
while read -r db; do
  docker compose exec -T postgres sh -c \
    'pg_restore -U "$POSTGRES_USER" -d postgres --clean --if-exists --create --exit-on-error' < "restore/$db.dump" || break
  echo "$db restored"
done < restore/databases.txt
```

6. **Compare.** Every database has to say `same`.

<!-- check_backup.sh: compare -->
```bash
while read -r db; do
  docker compose exec -T postgres sh -c 'psql -X -q -At -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$1" -f -' _ "$db" \
    < ops/fingerprints.sql | LC_ALL=C sort > "restore/$db.now"
  if LC_ALL=C sort "restore/$db.fingerprints" | cmp -s - "restore/$db.now"; then echo "$db: same"; else echo "$db: NOT the same"; fi
done < restore/databases.txt
```

7. **Delete the decrypted files:** `rm -r restore`. **Copy the ledger checkpoints back** from the second computer, before the
   first run. The script on that computer reports them as gone until this is done:

   ```bash
   ssh me@my-server 'mkdir -p -m 700 /opt/agent-ops/.state/ledger-checkpoints'
   scp -pr ~/Backups/agent-ops/ledger-checkpoints/* me@my-server:/opt/agent-ops/.state/ledger-checkpoints/
   ```

8. **Passwords.** All roles, also `POSTGRES_USER`, now have the passwords of the backup. With the old `.env` nothing is to
   do. Without it, set a new password for each role and write the same into `.env`. Commands inside the container go on
   working, because they need no password there. **Never run a migration or a `create-*-db.sh` again for this:** they
   change more than the password.

   ```bash
   docker compose exec postgres sh -c 'psql -X -U "$POSTGRES_USER" -d postgres'
   # then, per role:  \password cve_agent
   ```

9. **Check the decision ledger.** Build the images. Make a new signing key as in a
   [change of the key](cve-triage/ledger.md#change-the-key); the old public keys are in `ledger-signers` on the second computer.
   Then `ops/ledger-check.sh --verify` has to say `Ledger intact` for every estate. If it says that records are gone, read
   [the section below](#ledger-checkpoints-after-a-restore).
10. **Start again:** `sudo ops/install-timers.sh`, `ops/schedule.sh on`, `ops/doc-approver.sh up`,
    `ops/hive-mcp.sh up`, and one `ops/run-job.sh backup-daily --force`.

### Ledger checkpoints after a restore

Normally no backup is older than the newest ledger checkpoint: the check runs at 05:30, the backup at 05:45. After downtime, a
failed backup or a ledger check with `--force` it can be. If you restore such a backup, or any older one, the check rightly says
`record #14 of a signed checkpoint is gone`, or later `is not the one of its signed checkpoint`: decisions are missing.

If you know why, move the ledger checkpoints that are newer than the backup away, by hand, with a note that says who did it
and why. **The server first:** a copy that is only moved on the second computer comes back with the next fetch. The new folder must
be **beside** `ledger-checkpoints`, because everything in there counts as the folder of a database.

```bash
# on the server, in /opt/agent-ops/.state, then the same on the second computer in ~/Backups/agent-ops
moved=ledger-checkpoints-moved-2027-01-12
mkdir -m 700 "$moved"
mv ledger-checkpoints/agent_ops_plant/record-000000000014.txt* "$moved"/
echo "restored the backup of 2027-01-10, records 13 and 14 are lost. <name>" > "$moved/note.txt"
```

Between the two steps the second computer can report them as gone once. Never delete them: they prove that there were more
decisions.

### What to create again after a total loss

Nothing of this is in the backup:

- `.env` itself, from [.env.example](../.env.example): names of databases, roles and estates, all settings
- API keys: Anthropic or OpenAI, LangSmith, NVD. Delete the old ones at the provider
- both Telegram bot tokens (`/revoke` at @BotFather) and the chat ids
- the passwords of the database roles (step 8), and that of `cve_risk_owner`, which is in no file
- the tokens in `HIVE_MCP_TOKENS`, also in every client that uses them
- `BACKUP_AGE_RECIPIENT`: the same public key (`age-keygen -y ~/.config/agent-ops/backup.key`)
- the signing key of the ledger checkpoints and its `.signers` file (step 9)
- the files in the inbox folder, the ssh logins, the timers, the job log (it starts empty)

## Change the key

1. Make a new key on the second computer as in [set-up](#1-the-key-on-the-second-computer), under another file name.
2. Put its public key into `BACKUP_AGE_RECIPIENT` on the server, and run one backup and one restore test with it.
3. **Keep the old private key as long as a backup exists that was written for it,** 14 days on both computers.

If the private key has **leaked**, the old files can be read by whoever has both. Delete them on both computers after step
2, and change what they contain: the passwords of the roles. If it is **lost**, the old files are worthless: make a new key
and a new backup today.

## Limits

- Each database is consistent in itself. They are dumped one after the other, so the shared memory can know something
  newer than its source, or the other way round.
- **With the schedule off there is no backup and no message about it.**
- After downtime all missed timers start together, and the lock decides the order. The backup can then come after the
  first job.
- Between two backups up to one day is lost.
- A fingerprint covers the rows of ordinary tables. Views, functions, rights and sequences are restored, but not compared.
- A process that is killed hard can leave its temporary folder behind (`agent-ops-backup.*` or `agent-ops-restore.*` in
  `/tmp`), with readable dumps. Delete it by hand.
- The checksum shows a broken transfer, not a forged file.
- **Whoever controls the server can push the copies out.** They can't delete them, but they can offer 14 newer files with
  valid names and checksums, and the second computer keeps the newest 14. It refuses names more than one day in the
  future and can't tell more without the private key. So copy one backup now and then to a place that no script cleans up,
  and test a restore from it.
- Without the private key every backup is worthless.
