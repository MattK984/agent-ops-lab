#!/usr/bin/env bash
# Offline tests for ops/restore-test.sh (stand-in for docker, archives made here). Called by test_run_job.sh in CI.
# The round trip with a real Postgres is check_backup.sh.
#   bash ops/tests/test_restore_test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/../restore-test.sh"
T="$(mktemp -d)"; trap 'rm -rf "${T:?}"' EXIT
mkdir "$T/tmp"
export DOCKER="$T/docker" AGENT_OPS_LOCK_FILE="$T/lock" TMPDIR="$T/tmp"
# Restores nothing: the fingerprints of the "restored" databases are in $T/restored
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; echo "$*" >> "$d/calls"
case "$1" in
  run) exit "${FAKE_RUN_RC:-0}" ;;
  exec) ;;
  *) exit 0 ;;
esac
case "$*" in
  *pg_isready*) exit 0 ;;
  *pg_restore*) cat > /dev/null; [[ -z "${FAKE_KILL:-}" ]] || { kill -TERM "$PPID"; sleep 1; }
    [[ -z "${FAKE_RESTORE_FAIL:-}" ]] || { echo "pg_restore: error: broken" >&2; exit 1; }; exit 0 ;;
esac
while [[ $# -gt 1 && "$1" != -d ]]; do shift; done
db="$2"; sql="$(cat)"
case "$sql" in
  "CREATE ROLE"*) exit "${FAKE_ROLES_RC:-0}" ;;
  *hashtextextended*) cat "$d/restored/$db" ;;
  *finding_events*) [[ "$db" != agent_ops ]] || printf '%b\n' "${FAKE_DECISION:-no risk decision}" ;;
  *"SELECT count"*) [[ "$db" != agent_ops_docs ]] || echo "${FAKE_DOCUMENTS:-2}" ;;
  BEGIN*DELETE*ROLLBACK\;) echo "psql:<stdin>:1: ERROR:  ${FAKE_DELETE-docs.documents is append-only (DELETE blocked)}" >&2; exit 3 ;;
  *) echo "ERROR: unknown SQL" >&2; exit 9 ;;
esac
FAKE
chmod +x "$DOCKER"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; echo "  rc=${rc:-} out=${out:-}"; fi; }
run() { rm -f "${T:?}/calls"; out="$("$SCRIPT" 2>&1)"; rc=$?; }
clean() { [[ -z "$(ls -A "$T/tmp")" ]]; }
removed() { grep -q "^rm -f -v agent-ops-restore-test-[0-9a-f]*$" "$T/calls"; }
one_line() { [[ "$out" != *$'\n'* ]]; }
MEMBERS="databases.txt roles.sql agent_ops.dump agent_ops.fingerprints agent_ops_docs.dump agent_ops_docs.fingerprints"
reset() {
  rm -rf "${T:?}/a" "${T:?}/restored"; mkdir "$T/a" "$T/restored"
  printf 'agent_ops\nagent_ops_docs\n' > "$T/a/databases.txt"
  echo 'CREATE ROLE a;' > "$T/a/roles.sql"
  echo PGDMP > "$T/a/agent_ops.dump"; echo PGDMP > "$T/a/agent_ops_docs.dump"
  printf 'fingerprint|cve.runs|1200|7\nfingerprint|cve.cves|4|8\n' | tee "$T/a/agent_ops.fingerprints" > "$T/restored/agent_ops"
  printf 'fingerprint|docs.documents|1|5\n' | tee "$T/a/agent_ops_docs.fingerprints" > "$T/restored/agent_ops_docs"
}
archive() { tar -C "$T/a" -cf "$T/archive" "$@"; }

# ---------------------------------------------------------------- a good archive
reset; archive $MEMBERS
FAKE_DECISION='newest risk decision #7, CVE-2026-1 on hmi-01, accepted until 2027-03-31\033[31m' run < "$T/archive"
check "every table is the same -> exit 0" '[[ $rc -eq 0 && "$out" == *"restore test passed: 2 databases, 3 tables, "*" s" ]]'
check "one line per database, with counts" 'grep -qx "agent_ops: 2 tables, 1,204 rows, same" <<<"$out" && grep -qx "agent_ops_docs: 1 table, 1 row, same" <<<"$out"'
check "newest risk decision, without control characters" 'grep -qxF "agent_ops: newest risk decision #7, CVE-2026-1 on hmi-01, accepted until 2027-03-31[31m" <<<"$out"'
check "the protection is checked" 'grep -qx "agent_ops_docs: append-only protection works, docs.documents refuses a DELETE" <<<"$out"'
check "container, volume and temporary files are removed" 'removed && clean'
image="$(sed -n '/^  postgres:/,/image:/s/^    image: //p' "$HERE/../../compose.yaml")"
check "throwaway container: image of compose.yaml, no network, port or mount, with limits" 'line="$(grep "^run" "$T/calls")" && [[ "$line" == *"--network none --memory "*" --cpus "*" -v /var/lib/postgresql/data "*" $image postgres "* && "$line" != *" -p "* && "$line" != *":/"* ]]'
first="$(sed -n 's/^run -d --name \([^ ]*\) .*/\1/p' "$T/calls")"
check "never the live database: no compose, and only this container" '! grep -q compose "$T/calls" && ! grep -v -- "$first" "$T/calls"'
run < "$T/archive"
check "another random name for every test" '[[ -n "$first" ]] && ! grep -q -- "$first" "$T/calls"'

# ---------------------------------------------------------------- content that differs
reset; sed -i 's/|5$/|6/' "$T/a/agent_ops_docs.fingerprints"; archive $MEMBERS; run < "$T/archive"
check "one changed fingerprint -> exit 1, names the database, checks the others" '[[ $rc -eq 1 && "$out" == *"agent_ops: 2 tables, 1,204 rows, same"*"agent_ops_docs: NOT the same: docs.documents"* && "$out" != *passed* ]] && removed && clean'
reset; sed -i 1d "$T/restored/agent_ops"; archive $MEMBERS; run < "$T/archive"
check "a table that did not come back -> exit 1, also if the last database is fine" '[[ $rc -eq 1 && "$out" == *"agent_ops: NOT the same: cve.runs"*"agent_ops_docs: 1 table"* ]]'
reset; : > "$T/restored/agent_ops"; : > "$T/restored/agent_ops_docs"; : > "$T/a/agent_ops.fingerprints"; : > "$T/a/agent_ops_docs.fingerprints"
archive $MEMBERS; run < "$T/archive"
check "no table at all -> exit 1, never 0 tables, same" '[[ $rc -eq 1 && "$out" != *", same"* && "$out" == *"no table at all" ]]'
reset; archive $MEMBERS
FAKE_DELETE='update or delete on table "documents" violates foreign key constraint' run < "$T/archive"
check "a foreign key is not the protection -> exit 1" '[[ $rc -eq 1 && "$out" == *"agent_ops_docs: the append-only protection of docs.documents is gone"* ]]'
FAKE_DOCUMENTS=0 run < "$T/archive"
check "no document, nothing to protect -> said so, exit 0" '[[ $rc -eq 0 && "$out" == *"protection not checked, docs.documents is empty"* ]] && ! grep -q DELETE "$T/calls"'

# ---------------------------------------------------------------- failures inside, always cleaned up
FAKE_RESTORE_FAIL=1 run < "$T/archive"
check "pg_restore fails -> exit 1, names the database" '[[ $rc -eq 1 && "$out" == *"agent_ops: could not be restored: pg_restore: error: broken"* ]] && removed && clean'
FAKE_ROLES_RC=3 run < "$T/archive"
check "an error in the roles -> exit 1" '[[ $rc -eq 1 && "$out" == *"the roles could not be restored"* ]] && removed && clean'
FAKE_RUN_RC=125 run < "$T/archive"
check "no container -> exit 1, one line" '[[ $rc -eq 1 && "$out" == *"did not start"* ]] && one_line && removed && clean'
FAKE_KILL=1 run < "$T/archive"
check "a killed test leaves nothing behind" '[[ $rc -ne 0 && "$out" != *passed* ]] && removed && clean'

# ---------------------------------------------------------------- archives that are refused before a container starts
refused() { check "$1 -> one line, exit 1, no container" '[[ $rc -eq 1 && "$out" == *"'"$2"'"* && ! -e "$T/calls" ]] && one_line && clean'; }
run < /dev/null; refused "an empty input" "the archive is empty"
tar -cf "$T/none" -T /dev/null; run < "$T/none"; refused "an archive without members" "does not start with its list"
echo "age-encryption.org/v1" | run; run <<<"age-encryption.org/v1"; refused "a file that is still encrypted" "not a decrypted backup"
head -c 2000 "$T/archive" > "$T/cut"; run < "$T/cut"; refused "an archive cut in a member" "cut off"
block="$(tar -tRf "$T/archive" | sed -n 's/^block \([0-9]*\): agent_ops_docs.dump$/\1/p')"
head -c "$((block * 512))" "$T/archive" > "$T/cut"; run < "$T/cut"
refused "an archive cut between two members" "agent_ops_docs.dump is missing"
echo x > "$T/a/extra"; archive $MEMBERS extra; run < "$T/archive"; refused "a member that is not in the list" "does not announce: extra"
archive $MEMBERS agent_ops.dump; run < "$T/archive"; refused "a member twice" "does not announce: agent_ops.dump"
archive roles.sql databases.txt agent_ops.dump agent_ops.fingerprints agent_ops_docs.dump agent_ops_docs.fingerprints
run < "$T/archive"; refused "the list is not the first member" "does not start with its list"
: > "$T/a/databases.txt"; archive databases.txt roles.sql; run < "$T/archive"; refused "an empty list" "lists no database"
for db in ../x 'My-Data' '-x' 'a b' "a';drop"; do
  echo "$db" > "$T/a/databases.txt"; archive databases.txt roles.sql; run < "$T/archive"; refused "database $db" "a name that is not allowed"
done
reset; ln -sf /etc/passwd "$T/a/databases.txt"; archive $MEMBERS; run < "$T/archive"; refused "a link instead of the list" "lists no database"
reset; (cd "$T/a" && tar -cf "$T/archive" --transform 's,extra,../../evil,' -P $MEMBERS "$T/a/roles.sql"); run < "$T/archive"
refused "a member with a path" "does not announce: /"
out="$("$SCRIPT" file 2>&1 </dev/null)"; rc=$?
check "arguments -> usage" '[[ $rc -eq 1 && "$out" == *usage:* ]]'

# ---------------------------------------------------------------- the job lock
archive $MEMBERS; exec 8>"$T/lock"; flock -n 8
RESTORE_TEST_LOCK_WAIT=0 run < "$T/archive"; refused "a job is running" "a job is still running"
exec 8>&-
AGENT_OPS_LOCK_FILE="$T/none/lock" run < "$T/archive"; refused "a lock file of somebody else" "as the user of the jobs"
check "waits for 60 seconds" 'grep -qF "RESTORE_TEST_LOCK_WAIT:-60" "$SCRIPT"'

echo "restore-test: passed $pass, failed $fail"
[[ $fail -eq 0 ]]
