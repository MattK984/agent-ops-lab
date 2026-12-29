#!/usr/bin/env bash
# Offline tests for ops/backup.sh and its job (stand-ins for docker, age and curl, a copy of ops/ in a temp folder).
# Called by test_run_job.sh in CI. The round trip with real programs is check_backup.sh.
#   bash ops/tests/test_backup.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "${T:?}"' EXIT
mkdir -p "$T/repo/ops" "$T/tmp"
cp "$HERE"/../*.sh "$HERE/../fingerprints.sql" "$T/repo/ops/"
BACKUP="$T/repo/ops/backup.sh"; JOB="$T/repo/ops/run-job.sh"
DIR="$T/repo/.state/backups"; MARK="$T/repo/.state/backup-fetched"
export AGENT_OPS_ENV_FILE="$T/.env" AGENT_OPS_LOCK_FILE="$T/lock" AGENT_OPS_JOB_LOG="$T/jobs.log" TMPDIR="$T/tmp"
export DOCKER="$T/docker" AGE="$T/age" CURL="$T/curl"
# Two databases with 2 tables and 1 table. FAKE_FAIL: the database whose dump breaks off
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; echo "$*" >> "$d/calls"
case "$*" in
  "compose ps"*) [[ -n "${FAKE_DOWN:-}" ]] || echo abc; exit ;;
  *pg_dumpall*) [[ -z "${FAKE_NO_ROLES:-}" ]] || { echo "pg_dumpall: error: no way in" >&2; exit 1; }; echo "CREATE ROLE a;"; exit ;;
esac
db="${!#}"; sql="$(cat)"
case "$sql" in
  "SELECT datname"*) printf '%b' "${FAKE_DATABASES-agent_ops\nagent_ops_docs\n}" ;;
  "SELECT count(*)"*) echo "${FAKE_OWN:-0}" ;;
  "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;"*pg_export_snapshot*"--snapshot=\"\$SNAP\" -d $db"*COMMIT\;)
    ls -ld "$TMPDIR"/agent-ops-backup.* | cut -c1-10 > "$d/mode"
    echo "psql:<stdin>:1: WARNING:  something harmless" >&2
    printf 'fingerprint|x.a|3|5\n' >&2
    [[ "$db" == agent_ops_docs ]] || printf 'fingerprint|x.b|0|0\n' >&2
    printf 'PGDMP dump of %s\n' "$db"
    [[ "$db" != "${FAKE_KILL:-}" ]] || { kill -TERM "$PPID"; sleep 1; }
    [[ "$db" != "${FAKE_FAIL:-}" ]] || { echo "pg_dump: error: gone" >&2; exit 3; } ;;
  *) echo "unknown SQL" >&2; exit 9 ;;
esac
FAKE
# "Encrypts" with one line in front. A second line in the key is what a wrong one looks like
cat > "$AGE" <<'FAKE'
#!/usr/bin/env bash
[[ "$1 $2" == "-r age1"* && "$2" != *wrong* ]] || { echo "age: error: malformed recipient" >&2; exit 1; }
data="$(cat | base64 -w0)"; echo sealed
[[ -z "${FAKE_AGE_FAIL:-}" || -z "$data" ]] || { echo "age: error: no space" >&2; exit 1; }
printf '%s' "$data" | base64 -d
FAKE
cat > "$CURL" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; echo "$*" > "$d/curl_argv"; cat > /dev/null; printf 200
FAKE
chmod +x "$DOCKER" "$AGE" "$CURL"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; echo "  rc=${rc:-} out=${out:-}"; fi; }
run() { out="$("$@" 2>&1)"; rc=$?; }
env_file() { printf 'BACKUP_AGE_RECIPIENT=age1public\n%b' "${1:-}" > "$T/.env"; }
reset() { rm -rf "${T:?}/repo/.state" "${T:?}/calls" "${T:?}/curl_argv"; env_file; }
NOW="$(date +%s)" # one clock for all names
name_at() { echo "agent-ops-$(date -u -d "@$(date -d "$(date -d "@$NOW" "+%F %T") $1" +%s)" +%Y%m%dT%H%M%SZ).tar.age"; }
old_backup() { local n; n="$(name_at "$1")"; mkdir -p "$DIR"; echo old > "$DIR/$n"; echo sum > "$DIR/$n.sha256"; }
complete() { ls "$DIR" 2>/dev/null | grep -cE '^agent-ops-[0-9]{8}T[0-9]{6}Z\.tar\.age$'; }
one_line() { [[ $(wc -l <<<"$out") -eq 1 ]]; }
no_temp() { [[ -z "$(ls -A "$T/tmp")" ]]; }

# ---------------------------------------------------------------- a good backup
reset; run "$BACKUP"
name="$(ls "$DIR" | grep 'age$')"
check "one line: name, size, databases, tables, seconds" '[[ $rc -eq 0 && "$out" =~ ^agent-ops-[0-9]{8}T[0-9]{6}Z\.tar\.age:\ [0-9.]+[A-Z]*B,\ 2\ databases,\ 3\ tables,\ [0-9]+\ s$ ]]'
sizes="$(eval "$(sed -n '/^human_size() {/,/^}/p' "$BACKUP")"; for n in 999 1000 9901 10960 999000 999001 1450000 5000000000; do human_size "$n"; done | tr '\n' ' ')"
check "sizes are written the same with every coreutils, rounded up" '[[ "$sizes" == "999B 1.0KB 10KB 11KB 999KB 1.0MB 1.5MB 5.0GB " ]]'
check "backup and checksum, nothing else" '[[ "$(ls "$DIR")" == "$name"$'"'\n'"'"$name.sha256" ]]'
check "folder 700, files 600" '[[ "$(stat -c %a "$DIR" "$DIR"/* | tr "\n" " ")" == "700 600 600 " ]]'
check "the checksum file has 64 hex digits and the final name" '(cd "$DIR" && sha256sum -c --quiet "$name.sha256" 2>/dev/null) && grep -qxE "[0-9a-f]{64}  $name" "$DIR/$name.sha256"'
check "encrypted" '[[ "$(head -n 1 "$DIR/$name" | tr -d "\0")" == sealed ]]'
tail -n +2 "$DIR/$name" > "$T/archive"
check "the list comes first, then roles, dumps and fingerprints" '[[ "$(tar -tf "$T/archive" | tr "\n" " ")" == "databases.txt roles.sql agent_ops.dump agent_ops.fingerprints agent_ops_docs.dump agent_ops_docs.fingerprints " ]]'
check "a warning is not among the fingerprints" '[[ "$(tar -xOf "$T/archive" agent_ops.fingerprints)" == "fingerprint|x.a|3|5"$'"'\n'"'"fingerprint|x.b|0|0" ]]'
check "the temporary folder was private and is gone" '[[ "$(sort -u "$T/mode")" == drwx------ ]] && no_temp'
check "no table name in the output" '[[ "$out" != *x.a* ]]'

# ---------------------------------------------------------------- refusals: one line, exit 1, nothing written
refused() { # $1 = what, $2 = text
  check "$1 -> one line, exit 1, nothing written" '[[ $rc -eq 1 && "$out" == *"'"$2"'"* && ! -e "$DIR" ]] && one_line && no_temp'
}
reset; : > "$T/.env"; run "$BACKUP"; refused "no key" "BACKUP_AGE_RECIPIENT is empty"
reset; echo 'BACKUP_AGE_RECIPIENT=AGE-SECRET-KEY-1ABC' > "$T/.env"; run "$BACKUP"; refused "a private key" "not a public key"
check "the private key is not shown" '[[ "$out" != *1ABC* ]]'
reset; echo 'BACKUP_AGE_RECIPIENT=age1wrong' > "$T/.env"; run "$BACKUP"; refused "a mistyped key" "does not accept the key"
reset; run env AGE="$T/none" "$BACKUP"; refused "age missing" "age is not installed"
reset; run env FAKE_DOWN=1 "$BACKUP"; refused "Postgres down" "Postgres is not running"
for value in relative/dir '"/with space"' '/a b' / "/it's"; do
  reset; env_file "BACKUP_DIR=$value\n"; run "$BACKUP"; refused "BACKUP_DIR=$value" "BACKUP_DIR must be an absolute path"
done
reset; run "$BACKUP" --help; refused "an unknown option" "usage:"

# ---------------------------------------------------------------- failures: no complete file, no old one deleted
fails() { # $1 = what, $2 = text; there are 15 old backups and a .partial
  check "$1 -> one line, exit 1" '[[ $rc -eq 1 && "$out" == *"'"$2"'"* ]] && one_line'
  check "$1 -> all 15 old ones stay, no new file, no temporary files" '[[ $(complete) -eq 15 && $(ls "$DIR" | wc -l) -eq 31 ]] && no_temp'
}
reset; for d in $(seq 1 15); do old_backup "$d days ago"; done
touch "$DIR/$(name_at "20 days ago").partial"; mkdir -p "$(dirname "$MARK")"; touch "$MARK"
run env FAKE_FAIL=agent_ops_docs "$BACKUP"; fails "a failed dump" "the database agent_ops_docs could not be dumped: pg_dump: error: gone"
run env FAKE_NO_ROLES=1 "$BACKUP"; fails "no roles" "the roles could not be read: pg_dumpall: error: no way in"
run env FAKE_AGE_FAIL=1 "$BACKUP"; fails "age fails" "the backup could not be written: age: error: no space"
run env FAKE_DATABASES= "$BACKUP"; fails "no database" "no database to back up"
run env 'FAKE_DATABASES=agent_ops\nMy-Data\n' "$BACKUP"; fails "a name the restore test would refuse" 'the database \"My-Data\" can'
run env FAKE_OWN=2 "$BACKUP"; fails "tables in the database postgres" 'the database \"postgres\" has tables of its own'
run env TMPDIR="$T/none" "$BACKUP"; fails "no temporary folder" "no place for a temporary folder"
run env FAKE_KILL=agent_ops_docs "$BACKUP"
check "a killed backup leaves no file and no temporary folder" '[[ $rc -ne 0 && $(complete) -eq 15 && $(ls "$DIR" | wc -l) -eq 31 ]] && no_temp'

# ---------------------------------------------------------------- the newest 14, by name
mkdir "$DIR/agent-ops-20200101T000000Z.tar.age"
touch "$DIR/notes.txt" "$DIR/agent-ops-2020.tar.age" "$DIR/x-$(name_at "40 days ago")" "$DIR/$(name_at "40 days ago").bak" "$DIR/my.partial"
touch "$DIR/$(name_at "15 days ago")" # the date of the file says "new", the name says "oldest"
run "$BACKUP"
check "16 become 14, the oldest names go with their checksums" '[[ $rc -eq 0 && $(complete) -eq 15 && $(ls "$DIR" | grep -c "sha256$") -eq 14 && ! -e "$DIR/$(name_at "14 days ago")" && -e "$DIR/$(name_at "13 days ago")" ]]'
check "a .partial of an earlier run is gone" '[[ -z "$(ls "$DIR" | grep "age.partial$")" ]]'
check "foreign files and folders survive" '[[ -e "$DIR/notes.txt" && -e "$DIR/agent-ops-2020.tar.age" && -d "$DIR/agent-ops-20200101T000000Z.tar.age" && -e "$DIR/my.partial" && $(ls "$DIR" | grep -c "^x-\|bak$") -eq 2 ]]'
reset; for d in $(seq 1 14); do old_backup "$d days"; done; mkdir -p "$(dirname "$MARK")"; touch "$MARK"
run "$BACKUP"
check "names from the future never cost the new backup" '[[ $rc -eq 0 && $(complete) -eq 14 && -e "$DIR/${out%%:*}" ]]'

# ---------------------------------------------------------------- the copy outside
age_of_mark() { mkdir -p "$(dirname "$MARK")"; touch -d "$1" "$MARK"; }
reset; age_of_mark "$((7 * 86400 - 60)) seconds ago"; run "$BACKUP"
check "fetched just under 7 days ago -> 0" '[[ $rc -eq 0 ]]'
reset; age_of_mark "$((7 * 86400 + 5)) seconds ago"; run "$BACKUP"
check "more than 7 days -> 4, the backup is complete" '[[ $rc -eq 4 && "$out" == *"the backup is fine, but no other computer has fetched one for 7 days" && $(complete) -eq 1 ]]'
env_file 'BACKUP_FETCH_MAX_DAYS=0\n'; run "$BACKUP"; check "0 switches the check off" '[[ $rc -eq 0 ]]'
env_file 'BACKUP_FETCH_MAX_DAYS=08\n'; run "$BACKUP"; check "08 is a number" '[[ $rc -eq 0 ]]'
env_file 'BACKUP_FETCH_MAX_DAYS=soon\n'; run "$BACKUP"; check "not a number -> 7" '[[ $rc -eq 4 ]]'
reset; old_backup "8 days ago"; run "$BACKUP"
check "never fetched: the oldest backup counts" '[[ $rc -eq 4 && "$out" == *"for 8 days" ]]'
reset; old_backup "6 days ago"; run "$BACKUP"; check "never fetched, the oldest is 6 days old -> 0" '[[ $rc -eq 0 ]]'
run "$BACKUP" --fetch-age; check "--fetch-age uses the same rule" '[[ $rc -eq 0 && "$out" == 6 ]]'
age_of_mark "50 hours ago"; run "$BACKUP" --fetch-age; check "--fetch-age prints whole days" '[[ "$out" == 2 ]]'
reset; run "$BACKUP" --fetch-age; check "--fetch-age without any backup -> 0, changes nothing" '[[ "$out" == 0 && ! -e "$T/repo/.state" ]]'

run "$BACKUP" --dir; check "--dir prints the default and changes nothing" '[[ $rc -eq 0 && "$out" == "$DIR" && ! -e "$T/repo/.state" && ! -e "$T/calls" ]]'
env_file "BACKUP_DIR= \"$T/else\" \n"; run "$BACKUP" --dir; check "--dir prints BACKUP_DIR without quotes" '[[ "$out" == "$T/else" ]]'
run "$BACKUP"; check "BACKUP_DIR is used" '[[ $rc -eq 0 && $(ls "$T/else" | wc -l) -eq 2 && "$(stat -c %a "$T/else")" == 700 ]]'
env_file 'BACKUP_DIR=a b\n'; run "$BACKUP" --dir; check "--dir refuses a bad BACKUP_DIR" '[[ $rc -eq 1 ]] && one_line'

# ---------------------------------------------------------------- the job
TELEGRAM='TELEGRAM_BOT_TOKEN=1:T\nTELEGRAM_CHAT_ID=42\n'
reset; printf 'AGENT_OPS_SCHEDULE=on\nBACKUP_AGE_RECIPIENT=\n' > "$T/.env"
for force in "" --force; do
  run "$JOB" backup-daily $force
  check "job $force without a key -> skipped, no alert" '[[ $rc -eq 0 && "$out" == *"job=backup-daily result=skipped reason=not-configured" && ! -e "$DIR" && ! -e "$T/calls" ]]'
done
env_file 'AGENT_OPS_SCHEDULE=off\n'; run "$JOB" backup-daily
check "kill switch stops the backup" '[[ $rc -eq 0 && "$out" == *"result=skipped reason=AGENT_OPS_SCHEDULE=off" && ! -e "$DIR" ]]'
env_file "AGENT_OPS_SCHEDULE=on\n$TELEGRAM"; run "$JOB" backup-daily
check "the job writes a backup, without a container of its own" '[[ $rc -eq 0 && "$out" == *"2 databases"*"job=backup-daily result=ok exit=0"* && $(complete) -eq 1 && ! -e "$T/curl_argv" ]] && ! grep -q "compose run" "$T/calls"'
exec 8>"$T/lock"; flock -n 8
AGENT_OPS_LOCK_WAIT=0 run "$JOB" backup-daily
check "another job holds the lock -> skipped" '[[ $rc -eq 0 && "$out" == *another-job-running* && $(complete) -eq 1 ]]'
exec 8>&-
age_of_mark "9 days ago"; run "$JOB" backup-daily
check "exit 4 reaches the job log" '[[ $rc -eq 4 ]] && grep -q "job=backup-daily result=failed exit=4" "$T/jobs.log"'
check "exit 4 has its own message" 'grep -qF "text=⚠️ agent-ops job backup-daily on $(hostname): The backup is fine, but no other computer has fetched one for 9 days. Connect your second computer to the server once" "$T/curl_argv" && ! grep -q "failed on" "$T/curl_argv"'
FAKE_FAIL=agent_ops run "$JOB" backup-daily
check "every other failure keeps the usual message" '[[ $rc -eq 1 ]] && grep -q "text=⚠️ agent-ops job backup-daily failed on $(hostname) (exit 1, " "$T/curl_argv"'
cp "$BACKUP" "$T/real"; printf '#!/bin/sh\nexit 4\n' > "$T/docker4"; chmod +x "$T/docker4"
DOCKER="$T/docker4" run "$JOB" cve-triage-daily
check "exit 4 of another job keeps the usual message" '[[ $rc -eq 4 ]] && grep -q "cve-triage-daily failed on" "$T/curl_argv"'
check "the backup timer runs every day at 05:45" 'grep -qxF "OnCalendar=*-*-* 05:45:00 Europe/Berlin" "$HERE/../systemd/agent-ops-backup-daily.timer" && grep -qx "Persistent=true" "$HERE/../systemd/agent-ops-backup-daily.timer"'

echo "backup: passed $pass, failed $fail"
[[ $fail -eq 0 ]]
