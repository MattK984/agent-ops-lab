#!/usr/bin/env bash
# One encrypted file with all databases and roles of this stack (PROJ-25, docs/backup.md).
#   ops/run-job.sh backup-daily --force   # the way to start it by hand: with the job lock and the job log
#   ops/backup.sh                         # the job itself, takes no lock
#   ops/backup.sh --dir                   # prints the backup folder, changes nothing
#   ops/backup.sh --fetch-age             # whole days since another computer has fetched, changes nothing
# Reads BACKUP_AGE_RECIPIENT, BACKUP_DIR and BACKUP_FETCH_MAX_DAYS from .env. Needs `age` on this host.
#
# Guardrails:
#   - this host knows only the public key, so it can't read its own backups.
#   - unencrypted dumps exist only in a private temporary folder, deleted at the end, also after a failure.
#   - a file without .partial is always complete: it gets its name at the very end, after its .sha256.
#   - old backups are deleted only after a new one is complete: above 14, and only files with a full backup name.
#   - dump and fingerprints of a database come from the same snapshot, because the approver can write at any time.
#   - every database is found at run time. One that the restore test would refuse stops the backup.
#
# Exit codes: 0 done · 1 refused or failed · 4 the backup is fine, but the copy outside is too old
set -euo pipefail
umask 077

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${AGENT_OPS_ENV_FILE:-$REPO_DIR/.env}"
FETCHED="$REPO_DIR/.state/backup-fetched" # ops/fetch-backups.sh touches it after a check of all files
DOCKER="${DOCKER:-docker}"
AGE="${AGE:-age}"
KEEP=14
# As in ops/fetch-backups.sh and ops/restore-test.sh
BACKUP_NAME='^agent-ops-[0-9]{4}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9]Z\.tar\.age$'
DATABASE_NAME='^[a-z][a-z0-9_]{0,62}$'

die() { echo "backup: $1" >&2; exit 1; }

raw_value() {
  local line
  [[ -r "$ENV_FILE" ]] || return 0
  line="$(grep -E "^[[:space:]]*$1=" "$ENV_FILE" | tail -n 1 || true)"
  printf '%s' "${line#*=}"
}

# Read one key from .env without sourcing it (strips quotes and whitespace; as in run-job.sh)
env_value() {
  local value
  value="$(raw_value "$1")"
  printf '%s' "${value//[[:space:]\"\']/}"
}

# Prints BACKUP_DIR. env_value would remove a space and point to another folder, so a space is refused.
backup_dir() {
  local value
  value="$(raw_value BACKUP_DIR)"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  if [[ "$value" =~ ^\"(.*)\"$ || "$value" =~ ^\'(.*)\'$ ]]; then value="${BASH_REMATCH[1]}"; fi
  value="${value:-$REPO_DIR/.state/backups}"
  [[ "$value" == /?* && "$value" != *[[:space:][:cntrl:]\"\'\\]* ]] ||
    die "BACKUP_DIR must be an absolute path without spaces or quotes"
  printf '%s\n' "$value"
}

# Complete backups in the folder, oldest first: by the time in the name, never by the date of the file
backups() {
  local path name
  for path in "$dir"/agent-ops-*.tar.age; do
    name="${path##*/}"
    [[ -f "$path" && "$name" =~ $BACKUP_NAME ]] || continue
    printf '%s\n' "$name"
  done | LC_ALL=C sort
}

# Seconds since another computer has fetched. Never: since the oldest backup. No backup: 0
fetch_age() {
  local since oldest age
  if [[ -e "$FETCHED" ]]; then
    since="$(stat -c %Y "$FETCHED")"
  else
    oldest="$(backups | sed -n 1p)"
    [[ -n "$oldest" ]] || { echo 0; return 0; }
    since="$(date -u -d "${oldest:10:8} ${oldest:19:2}:${oldest:21:2}:${oldest:23:2}" +%s)"
  fi
  age=$(($(date +%s) - since))
  echo $((age > 0 ? age : 0))
}

psql_in() { # $1 = database, SQL on stdin
  "$DOCKER" compose exec -T postgres sh -c \
    'exec psql -X -q -At -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$1" -f -' _ "$1"
}

# What a program says went wrong, for the one line of ours. Never a fingerprint.
# The extra space in the set: tr of uutils 0.7 does not count it as printable
first_error() { grep -v '^fingerprint|' "$1" | grep -iE -m 1 'error|fatal' | tr -cd '[:print:] ' | cut -c1-200 || true; }

# The dump goes to stdout, the fingerprints to stderr, both from one snapshot
dump_script() { # $1 = database, its name is checked
  cat <<'SQL'
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT pg_export_snapshot() AS snap \gset
\setenv SNAP :snap
\o /dev/stderr
SQL
  cat "$REPO_DIR/ops/fingerprints.sql"
  printf '\\o\n\\! exec pg_dump -U "$POSTGRES_USER" -Fc --snapshot="$SNAP" -d %s\n' "$1"
  cat <<'SQL'
\if :SHELL_ERROR
\warn dump failed
SELECT 1/0;
\endif
COMMIT;
SQL
}

dir="$(backup_dir)"
case "${1:-}" in
  "") ;;
  --dir) printf '%s\n' "$dir"; exit 0 ;;
  --fetch-age) age="$(fetch_age)"; echo $((age / 86400)); exit 0 ;;
  *) die "usage: $0 [--dir | --fetch-age]" ;;
esac

# ---------------------------------------------------------------- refuse before anything is written
recipient="$(env_value BACKUP_AGE_RECIPIENT)"
[[ -n "$recipient" ]] || die "BACKUP_AGE_RECIPIENT is empty; set the public key in .env (docs/backup.md)"
# The value is not shown: somebody may have pasted the private key
[[ "$recipient" == age1* ]] || die "BACKUP_AGE_RECIPIENT is not a public key of age: it has to start with age1"
command -v "$AGE" >/dev/null 2>&1 || die "age is not installed on this host (docs/backup.md)"
"$AGE" -r "$recipient" </dev/null >/dev/null 2>&1 || die "age does not accept the key in BACKUP_AGE_RECIPIENT"
cd "$REPO_DIR"
[[ -n "$("$DOCKER" compose ps -q --status running postgres 2>/dev/null </dev/null || true)" ]] ||
  die "Postgres is not running; start it first (docker compose up -d postgres)"
{ mkdir -p "$dir" && chmod 700 "$dir"; } 2>/dev/null || die "the backup folder $dir can't be created or made private"

work=""
name=""
# If the backup did not get its name, nothing of it stays. A complete one is never touched here.
clean_up() {
  [[ -z "$work" ]] || rm -rf "${work:?}"
  [[ -z "$name" || -e "$dir/$name" ]] || rm -f "${dir:?}/${name:?}.partial" "${dir:?}/${name:?}.sha256"
}
trap clean_up EXIT
work="$(mktemp -d "${TMPDIR:-/tmp}/agent-ops-backup.XXXXXX" 2>/dev/null)" || die "no place for a temporary folder"

# ---------------------------------------------------------------- collect
start="$(date +%s)"
# shellcheck disable=SC2016 # the container knows its owner
"$DOCKER" compose exec -T postgres sh -c 'exec pg_dumpall -U "$POSTGRES_USER" --roles-only' \
  </dev/null >"$work/roles.sql" 2>"$work/err" || die "the roles could not be read: $(first_error "$work/err")"
[[ -s "$work/roles.sql" ]] || die "the roles could not be read: no output"

psql_in postgres >"$work/databases.txt" 2>"$work/err" <<'SQL' || die "the list of databases could not be read: $(first_error "$work/err")"
SELECT datname FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres' ORDER BY 1;
SQL
[[ -s "$work/databases.txt" ]] || die "Postgres has no database to back up"
databases=()
while IFS= read -r db; do
  [[ "$db" =~ $DATABASE_NAME ]] ||
    die "the database \"$(printf '%s' "$db" | tr -cd '[:print:] ')\" can't be backed up: use a-z, 0-9 and _ in its name, starting with a letter"
  databases+=("$db")
done <"$work/databases.txt"

own="$(psql_in postgres 2>"$work/err" <<'SQL'
SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind IN ('r', 'p') AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_';
SQL
)" || die "the database \"postgres\" could not be checked: $(first_error "$work/err")"
[[ "$own" == 0 ]] ||
  die "the database \"postgres\" has tables of its own and is not part of a backup; move them to another database"

members=(databases.txt roles.sql) # the list is the first member
tables=0
for db in "${databases[@]}"; do
  dump_script "$db" | psql_in "$db" >"$work/$db.dump" 2>"$work/err" ||
    die "the database $db could not be dumped: $(first_error "$work/err")"
  [[ "$(head -c 5 "$work/$db.dump" | tr -d '\0')" == PGDMP ]] || die "the database $db could not be dumped: no dump arrived"
  grep '^fingerprint|' "$work/err" >"$work/$db.fingerprints" || true # a database without tables has none
  tables=$((tables + $(wc -l <"$work/$db.fingerprints")))
  members+=("$db.dump" "$db.fingerprints")
done

# ---------------------------------------------------------------- pack, encrypt, name
free_name() {
  local candidate
  while candidate="agent-ops-$(date -u +%Y%m%dT%H%M%SZ).tar.age" && [[ -e "$dir/$candidate" ]]; do sleep 1; done
  printf '%s' "$candidate"
}
name="$(free_name)"
{ tar -C "$work" -cf - "${members[@]}" | "$AGE" -r "$recipient" >"$dir/$name.partial"; } 2>"$work/err" ||
  die "the backup could not be written: $(first_error "$work/err")"
[[ -s "$dir/$name.partial" ]] || die "the backup could not be written: the file is empty"
sum="$(sha256sum <"$dir/$name.partial")"
printf '%s  %s\n' "${sum%% *}" "$name" >"$dir/$name.sha256" || die "the checksum could not be written"
sync "$dir/$name.partial" "$dir/$name.sha256" || die "the backup could not be written to the disk"
mv "$dir/$name.partial" "$dir/$name" || die "the backup could not be renamed"

# ---------------------------------------------------------------- only now delete old ones
# The new backup always stays, also if the clock was wrong and older ones have a later time in their names
backups | { grep -vxF "$name" || true; } | head -n "-$((KEEP - 1))" | while IFS= read -r old; do
  rm -f "${dir:?}/${old:?}" "${dir:?}/${old:?}.sha256"
done
for path in "$dir"/agent-ops-*.tar.age.partial; do
  old="${path##*/}"
  [[ ! -f "$path" || ! "${old%.partial}" =~ $BACKUP_NAME ]] || rm -f "${dir:?}/${old:?}"
done

count() { if [[ "$1" -eq 1 ]]; then echo "1 $2"; else echo "$1 $2s"; fi; }
# 10960 -> 11KB, 1450000 -> 1.5MB, always rounded up. Not numfmt: GNU writes KB and uutils (Ubuntu 26.04) kB
human_size() {
  local bytes="$1" unit=1 name=B next
  for next in KB MB GB TB; do
    # 999001 bytes would round up to 1000KB: that is 1.0MB
    (((bytes + unit - 1) / unit >= 1000)) || break
    unit=$((unit * 1000)) name="$next"
  done
  local tenths=$(((bytes * 10 + unit - 1) / unit))
  if ((unit == 1)); then echo "$bytes$name"
  elif ((tenths < 100)); then echo "$((tenths / 10)).$((tenths % 10))$name"
  else echo "$(((bytes + unit - 1) / unit))$name"; fi
}
echo "$name: $(human_size "$(stat -c %s "$dir/$name")"), $(count "${#databases[@]}" database), $(count "$tables" table), $(($(date +%s) - start)) s"

# ---------------------------------------------------------------- is the copy outside too old?
limit="$(env_value BACKUP_FETCH_MAX_DAYS)"
[[ "$limit" =~ ^[0-9]{1,5}$ ]] || limit=7
age="$(fetch_age)"
if ((10#$limit > 0 && age > 10#$limit * 86400)); then
  echo "backup: the backup is fine, but no other computer has fetched one for $((age / 86400)) days" >&2
  exit 4
fi
