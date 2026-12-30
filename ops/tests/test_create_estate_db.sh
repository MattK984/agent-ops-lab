#!/usr/bin/env bash
# Offline tests for ops/create-estate-db.sh (fake docker, temp .env). Called by test_run_job.sh in CI.
#   bash ops/tests/test_create_estate_db.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/../create-estate-db.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
export AGENT_OPS_ENV_FILE="$T/.env" DOCKER="$T/docker"
# Remembers which databases exist and which are migrated, like the server would
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; sql="$(cat)"
echo "$*" >> "$d/argv"; printf '%s\n' "$sql" >> "$d/sql"
case "$sql" in
  *"FROM pg_database WHERE datname = 'agent_ops_plant'"*) cat "$d/exists" 2>/dev/null ;;
  "CREATE DATABASE agent_ops_plant;") echo 1 > "$d/exists" ;;
  *"to_regclass('cve.analysis_tiers')"*"IS NOT NULL;") cat "$d/migrated" 2>/dev/null ;;
  *"CREATE OR REPLACE VIEW cve.analysis_tiers"*)
    [[ "${FAKE_MIGRATE_RC:-0}" -eq 0 ]] || exit "$FAKE_MIGRATE_RC"
    echo 1 > "$d/migrated" ;;
esac
exit 0
FAKE
chmod +x "$DOCKER"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; fi; }
reset() { rm -f "$T/argv" "$T/sql" "$T/exists" "$T/migrated"; }
printf 'POSTGRES_DB=main_db\nCVE_AGENT_USER=cve_agent\nCVE_AGENT_PASSWORD="S3CRET-pw"\n' > "$T/.env"

for bad in 'Plant' '1plant' 'plant-db' 'plant;drop' '' 'a b' "$(printf 'a%.0s' {1..32})"; do
  out="$("$SCRIPT" "$bad" 2>&1)"; rc=$?
  check "invalid name '$bad' refused before docker" '[[ $rc -eq 2 && "$out" == *"invalid database name"* && ! -e "$T/argv" ]]'
done
out="$("$SCRIPT" 2>&1)"; rc=$?
check "no name -> usage" '[[ $rc -eq 2 && "$out" == usage:* && ! -e "$T/argv" ]]'
out="$("$SCRIPT" main_db 2>&1)"; rc=$?
check "main database refused before docker" '[[ $rc -eq 2 && "$out" == "refused: main_db is the main database"* && ! -e "$T/argv" ]]'
out="$("$SCRIPT" agent_ops_hive 2>&1)"; rc=$?
check "the shared memory's database refused before docker" '[[ $rc -eq 2 && "$out" == *"shared memory"* && ! -e "$T/argv" ]]'
out="$("$SCRIPT" postgres 2>&1)"; rc=$?
check "system database refused" '[[ $rc -eq 2 && "$out" == refused:* && ! -e "$T/argv" ]]'

out="$("$SCRIPT" agent_ops_plant 2>&1)"; rc=$?
check "first run creates and migrates" '[[ $rc -eq 0 && "$out" == *"database agent_ops_plant created"* && -e "$T/migrated" ]]'
order="$(grep -oE '^\\echo applying db/migrations/[0-9]+' "$T/sql" | grep -oE '[0-9]+$' | tr '\n' ' ')"
check "migrations 002 to 010 in order" '[[ "$order" == "002 003 004 005 006 007 008 009 010 " ]]'
check "init script comes first" '[[ $(grep -n "CREATE TABLE IF NOT EXISTS cve.runs" "$T/sql" | cut -d: -f1) -lt $(grep -n "applying db/migrations/002" "$T/sql" | cut -d: -f1) ]]'
check "agent role and password from .env reach psql on stdin" 'grep -qx "\\\\set agent_user .cve_agent." "$T/sql" && grep -qx "\\\\set agent_pw .S3CRET-pw." "$T/sql"'
check "password never in the arguments or the output" '! grep -q S3CRET "$T/argv" && [[ "$out" != *S3CRET* ]]'
check "one transaction, as the owner" 'grep -q -- "agent_ops_plant --single-transaction" "$T/argv" && grep -q "POSTGRES_USER" "$T/argv"'

rm -f "$T/argv" "$T/sql"
out="$("$SCRIPT" agent_ops_plant 2>&1)"; rc=$?
check "second run changes nothing" '[[ $rc -eq 0 && "$out" == *"already migrated"* && "$out" == *"after 007 by hand"* ]] && ! grep -qE "CREATE|ALTER|GRANT" "$T/sql"'

reset
out="$(FAKE_MIGRATE_RC=3 "$SCRIPT" agent_ops_plant 2>&1)"; rc=$?
check "failed migration -> failure, no success line" '[[ $rc -ne 0 && "$out" != *"applied to"* ]]'
out="$("$SCRIPT" agent_ops_plant 2>&1)"; rc=$?
check "retry after a failure finishes the job" '[[ $rc -eq 0 && "$out" == *"database agent_ops_plant exists"* && -e "$T/migrated" ]]'

reset
printf 'CVE_AGENT_USER=cve_agent\n' > "$T/.env"
out="$("$SCRIPT" agent_ops_plant 2>&1)"; rc=$?
check "missing agent password -> stop before docker" '[[ $rc -eq 1 && "$out" == *CVE_AGENT_PASSWORD* && ! -e "$T/argv" ]]'
out="$("$SCRIPT" agent_ops 2>&1)"; rc=$?
check "POSTGRES_DB missing -> its default is refused" '[[ $rc -eq 2 && "$out" == refused:* ]]'
printf 'CVE_AGENT_USER=cve_risk_owner\nCVE_AGENT_PASSWORD=S3CRET-pw\n' > "$T/.env"
out="$("$SCRIPT" agent_ops_plant 2>&1)"; rc=$?
check "the risk owner's login as the agent refused before docker" '[[ $rc -eq 2 && "$out" == *cve_risk_owner* && "$out" != *S3CRET* && ! -e "$T/argv" ]]'
printf 'CVE_AGENT_USER=cve_agent\nCVE_AGENT_PASSWORD=S3CRET$x\n' > "$T/.env"
out="$("$SCRIPT" agent_ops_plant 2>&1)"; rc=$?
check "password compose would read differently -> stop, not shown" '[[ $rc -eq 1 && "$out" == *"hex password"* && "$out" != *S3CRET* && ! -e "$T/argv" ]]'

echo "create-estate-db: passed $pass, failed $fail"
[[ $fail -eq 0 ]]
