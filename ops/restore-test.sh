#!/usr/bin/env bash
# Prove that a backup can be restored: all databases go into a throwaway Postgres, and every table is compared
# (PROJ-25, docs/backup.md). Reads a DECRYPTED backup on stdin, so the private key stays on the computer that has it:
#   age -d -i <key file> <backup file> | ssh <server> /opt/agent-ops/ops/restore-test.sh
# Run it as the user of the jobs: the job lock belongs to that user.
#
# Guardrails:
#   - never connects to the live database. The container is a new one with a random name, without network, port or
#     mount of this host, and with limits for memory and CPU.
#   - container, volume and temporary files are removed at the end, also after a failure or Ctrl-C.
#   - never runs next to a job: takes the job lock, gives up after 60 seconds.
#   - the archive is data: only the expected names, and exactly the members that its own list announces. An empty
#     or cut-off archive is a failure.
#   - prints names, counts and the newest risk decision: no person's name, no free text.
#
# Exit codes: 0 every table is the same · 1 refused, failed or different
set -euo pipefail
umask 077
export LC_ALL=C

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCK_FILE="${AGENT_OPS_LOCK_FILE:-/tmp/agent-ops-jobs.lock}"
DOCKER="${DOCKER:-docker}"
DATABASE_NAME='^[a-z][a-z0-9_]{0,62}$' # as in ops/backup.sh

die() { echo "restore test: $1" >&2; exit 1; }
printable() { tr -cd '[:print:] \n' | cut -c1-300; }
first_error() { grep -iE -m 1 'error|fatal' "$work/err" | printable || true; }
count() { if [[ "$1" -eq 1 ]]; then echo "1 $2"; else echo "$(thousands "$1") $2s"; fi; }
thousands() { # 1204 -> 1,204
  local n="$1" out=""
  while ((${#n} > 3)); do out=",${n: -3}$out"; n="${n:0:${#n}-3}"; done
  printf '%s' "$n$out"
}

[[ $# -eq 0 && ! -t 0 ]] || die "usage: age -d -i <key file> <backup file> | $0"
start="$(date +%s)"

# ---------------------------------------------------------------- lock
command -v flock >/dev/null || die "flock is missing; run the test on the server"
{ exec 9>"$LOCK_FILE"; } 2>/dev/null || die "the lock file $LOCK_FILE can't be opened; run the test as the user of the jobs"
flock -w "${RESTORE_TEST_LOCK_WAIT:-60}" 9 || die "a job is still running; try again later"

work=""
container=""
clean_up() {
  trap '' INT TERM HUP PIPE
  if [[ -n "$container" ]] && ! "$DOCKER" rm -f -v "$container" >/dev/null 2>&1 </dev/null &&
    "$DOCKER" container inspect "$container" >/dev/null 2>&1 </dev/null; then
    echo "restore test: remove the container by hand: docker rm -f -v $container" >&2
  fi
  [[ -z "$work" ]] || rm -rf "${work:?}"
}
trap clean_up EXIT
work="$(mktemp -d "${TMPDIR:-/tmp}/agent-ops-restore.XXXXXX" 2>/dev/null)" || die "no place for a temporary folder"

# ---------------------------------------------------------------- the archive: exactly what its list announces
archive="$work/archive.tar"
cat >"$archive" || die "the archive could not be stored"
[[ -s "$archive" ]] || die "the archive is empty"
tar -tf "$archive" >"$work/members" 2>/dev/null || die "the archive is cut off, or not a decrypted backup"
# To stdout and never to a path from the archive: a member can't write anywhere, and a link has no content
member() { tar -xOf "$archive" "$1" 2>/dev/null; }

[[ "$(sed -n 1p "$work/members")" == databases.txt ]] || die "the archive does not start with its list of databases"
member databases.txt >"$work/databases.txt" || die "the list of databases can't be read"
databases=()
printf '%s\n' databases.txt roles.sql >"$work/expected"
while IFS= read -r db || [[ -n "$db" ]]; do
  [[ "$db" =~ $DATABASE_NAME ]] || die "the archive lists a database with a name that is not allowed"
  databases+=("$db")
  printf '%s\n' "$db.dump" "$db.fingerprints" >>"$work/expected"
done <"$work/databases.txt"
[[ ${#databases[@]} -gt 0 ]] || die "the archive lists no database"
sort "$work/expected" >"$work/expected.sorted"
sort "$work/members" >"$work/members.sorted"
missing="$(comm -23 "$work/expected.sorted" "$work/members.sorted" | sed -n 1p)"
[[ -z "$missing" ]] || die "the archive is not complete: $missing is missing"
extra="$(comm -13 "$work/expected.sorted" "$work/members.sorted" | sed -n 1p | printable)"
[[ -z "$extra" ]] || die "the archive has a member that its list does not announce: $extra"

# ---------------------------------------------------------------- a throwaway Postgres
image="$(awk '/^  [a-z]/ { inside = ($1 == "postgres:") } inside && $1 == "image:" { print $2; exit }' "$REPO_DIR/compose.yaml")"
[[ -n "$image" ]] || die "compose.yaml names no image for postgres"
random="$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
owner="restore_test_$random" # a superuser that is not in the backup, otherwise restoring the roles gives an error
# A signal waits until docker has answered, otherwise the container could start after the clean-up
stopped=""
trap 'stopped=1' INT TERM HUP
container="agent-ops-restore-test-$random"
# No parallel index builds: they need more shared memory than a container has
"$DOCKER" run -d --name "$container" --network none --memory 512m --cpus 1 --shm-size 128m \
  -v /var/lib/postgresql/data -e "POSTGRES_USER=$owner" -e POSTGRES_DB=postgres -e POSTGRES_HOST_AUTH_METHOD=trust \
  "$image" postgres -c max_parallel_maintenance_workers=0 >/dev/null 2>"$work/err" </dev/null ||
  die "the throwaway Postgres did not start: $(first_error)"
trap - INT TERM HUP
[[ -z "$stopped" ]] || die "stopped"

inside() { "$DOCKER" exec -i "$container" "$@"; }
sql_in() { inside psql -X -q -At -v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$owner" -d "$1" -f -; } # SQL on stdin
# The image starts a temporary server first that answers only on the socket, so ask 127.0.0.1
tries=0
until inside pg_isready -q -h 127.0.0.1 -U "$owner" -d postgres >/dev/null 2>&1 </dev/null; do
  tries=$((tries + 1))
  [[ $tries -lt 60 ]] || die "the throwaway Postgres did not answer within 60 tries"
  sleep 1
done

# ---------------------------------------------------------------- restore and compare
member roles.sql >"$work/roles.sql" || die "roles.sql can't be read"
[[ -s "$work/roles.sql" ]] || die "roles.sql is empty"
sql_in postgres <"$work/roles.sql" >/dev/null 2>"$work/err" || die "the roles could not be restored: $(first_error)"

failed=0
all_tables=0
complain() { echo "restore test: $1" >&2; failed=1; }

restore() { # $1 = database
  local db="$1" tables rows different
  member "$db.fingerprints" | sort >"$work/before" || { complain "$db: its fingerprints can't be read"; return 0; }
  member "$db.dump" >"$work/dump" || { complain "$db: its dump can't be read"; return 0; }
  inside pg_restore -h 127.0.0.1 -U "$owner" -d postgres --create --exit-on-error <"$work/dump" >/dev/null 2>"$work/err" ||
    { complain "$db: could not be restored: $(first_error)"; return 0; }
  sql_in "$db" <"$REPO_DIR/ops/fingerprints.sql" 2>"$work/err" >"$work/unsorted" ||
    { complain "$db: could not be compared: $(first_error)"; return 0; }
  sort "$work/unsorted" >"$work/after"
  if ! cmp -s "$work/before" "$work/after"; then
    different="$(comm -3 "$work/before" "$work/after" | cut -d'|' -f2 | sort -u | printable | paste -sd, - | sed 's/,/, /g')"
    complain "$db: NOT the same: ${different:-the list of tables}"
    return 0
  fi
  tables="$(wc -l <"$work/after")"
  rows="$(awk -F'|' '{ n += $3 } END { printf "%.0f", n }' "$work/after")"
  all_tables=$((all_tables + tables))
  if [[ "$tables" -eq 0 ]]; then
    echo "$db: has no tables"
  else
    echo "$db: $(count "$tables" table), $(count "$rows" row), same"
  fi
}

# The newest risk decision, so that a person recognises their own data
newest_decision() { # $1 = database
  local found
  found="$(sql_in "$1" 2>"$work/err" <<'SQL'
SELECT to_regnamespace('cve') IS NOT NULL AS cve, to_regclass('cve.finding_events') IS NOT NULL AS events \gset
\if :events
SELECT coalesce((
  SELECT format('newest risk decision #%s, %s on %s, %s', e.id, e.cve_id, e.host_id,
                CASE e.reason WHEN 'acceptance_revoked' THEN 'revoked'
                              ELSE 'accepted until ' || coalesce(to_jsonb(e)->>'valid_until', 'unknown') END)
    FROM cve.finding_events e
   WHERE e.reason IN ('risk_accepted', 'acceptance_revoked')
   ORDER BY e.id DESC LIMIT 1), 'no risk decision');
\elif :cve
SELECT 'no risk decision';
\endif
SQL
)" || { complain "$1: the risk decisions could not be read: $(first_error)"; return 0; }
  [[ -z "$found" ]] || echo "$1: $(printf '%s' "$found" | tr '\n' ' ' | printable)"
}

# Only the trigger's own message counts: a foreign key would refuse many deletes as well. Always rolled back.
protection() { # $1 = database
  local rows
  rows="$(sql_in "$1" 2>"$work/err" <<'SQL'
SELECT to_regclass('docs.documents') IS NOT NULL AS documents \gset
\if :documents
SELECT count(*) FROM docs.documents;
\endif
SQL
)" || { complain "$1: docs.documents could not be read: $(first_error)"; return 0; }
  [[ -n "$rows" ]] || return 0
  if [[ "$rows" == 0 ]]; then
    echo "$1: append-only protection not checked, docs.documents is empty"
    return 0
  fi
  sql_in "$1" >/dev/null 2>"$work/err" <<<'BEGIN; DELETE FROM docs.documents; ROLLBACK;' || true
  if grep -qF 'docs.documents is append-only (DELETE blocked)' "$work/err"; then
    echo "$1: append-only protection works, docs.documents refuses a DELETE"
  else
    complain "$1: the append-only protection of docs.documents is gone"
  fi
}

for db in "${databases[@]}"; do
  failed_before=$failed
  failed=0
  restore "$db"
  if [[ $failed -eq 0 ]]; then
    newest_decision "$db"
    protection "$db"
  fi
  [[ $failed_before -eq 0 ]] || failed=1
done

seconds=$(($(date +%s) - start))
[[ $failed -eq 0 ]] || die "FAILED after $seconds s"
[[ $all_tables -gt 0 ]] || die "FAILED: the backup has no table at all"
echo "restore test passed: $(count "${#databases[@]}" database), $(count "$all_tables" table), $seconds s"
