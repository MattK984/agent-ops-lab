#!/usr/bin/env bash
# Offline tests for ops/create-hive-db.sh (fake docker, temp .env). Called by test_run_job.sh in CI.
#   bash ops/tests/test_create_hive_db.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/../create-hive-db.sh"
T="$(mktemp -d)"; trap 'rm -rf "${T:?}"' EXIT
export AGENT_OPS_ENV_FILE="$T/.env" DOCKER="$T/docker"
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; sql="$(cat)"
echo "$*" >> "$d/argv"; printf '%s\n' "$sql" >> "$d/sql"
case "$sql" in
  *"FROM pg_database WHERE datname = 'agent_ops_hive'"*) cat "$d/exists" 2>/dev/null ;;
  *"FROM pg_database WHERE datname = '${FAKE_MISSING:-none}'"*) ;;
  *"FROM pg_database WHERE datname = "*) echo 1 ;;
  "CREATE DATABASE agent_ops_hive;") echo 1 > "$d/exists" ;;
  *"to_regnamespace('cve')"*) printf '%s' "${FAKE_FOREIGN:-}" ;;
  *"CREATE SCHEMA IF NOT EXISTS hive"*) exit "${FAKE_APPLY_RC:-0}" ;;
  *"REVOKE ALL ON SCHEMA docs"*) exit "${FAKE_SOURCE_RC:-0}" ;;
esac
exit 0
FAKE
chmod +x "$DOCKER"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; echo "  rc=${rc:-} out=${out:-}"; fi; }
reset() { rm -f "${T:?}/argv" "${T:?}/sql" "${T:?}/exists"; }
BASE='POSTGRES_USER=owner\nPOSTGRES_DB=main_db\nCVE_DB=plant_db\nCVE_AGENT_USER=cve_agent\nDASHBOARD_DB_USER=dash\nHIVE_WRITER_PASSWORD="S3CRET-a"\nHIVE_READER_PASSWORD=S3CRET-b\nHIVE_SOURCE_PASSWORD=S3CRET-c\n'

printf "$BASE" > "$T/.env"
out="$("$SCRIPT" 2>&1)"; rc=$?
check "first run creates and applies, with default names" '[[ $rc -eq 0 && "$out" == *"database agent_ops_hive created"*"roles hive_writer, hive_reader applied to agent_ops_hive"*"role hive_source_reader can read the needed columns in plant_db"*"in agent_ops_docs"*"in agent_ops_news" ]]'
check "schema before roles" '[[ "$(grep -oE "^.echo applying db/hive/[0-9]+" "$T/sql" | grep -oE "[0-9]+$" | tr "\n" " ")" == "001 002 " ]]'
for line in "writer_user hive_writer" "writer_pw S3CRET-a" "reader_user hive_reader" "reader_pw S3CRET-b" "reader_user hive_source_reader" "reader_pw S3CRET-c"; do
  check "'$line' reaches psql on stdin" 'grep -qx "\\\\set ${line%% *} .${line#* }." "$T/sql"'
done
check "passwords never in the arguments or the output" '! grep -q S3CRET "$T/argv" && [[ "$out" != *S3CRET* ]]'
for target in agent_ops_hive plant_db agent_ops_docs agent_ops_news; do
  check "one transaction in $target" '[[ $(grep -c -- "$target --single-transaction" "$T/argv") -eq 1 ]]'
done
check "nothing else goes to the source databases" '[[ $(grep -cE " (plant_db|agent_ops_docs|agent_ops_news)( |$)" "$T/argv") -eq 3 ]]'
out="$("$SCRIPT" 2>&1)"; rc=$?
check "second run applies again, creates nothing" '[[ $rc -eq 0 && "$out" == *"database agent_ops_hive exists"* && $(grep -c "^CREATE DATABASE" "$T/sql") -eq 1 ]]'
out="$(FAKE_APPLY_RC=3 "$SCRIPT" 2>&1)"; rc=$?
check "failed apply -> failure, no success line" '[[ $rc -ne 0 && "$out" != *"applied to"* ]]'
out="$(FAKE_SOURCE_RC=3 "$SCRIPT" 2>&1)"; rc=$?
check "failed source role -> failure" '[[ $rc -ne 0 && "$out" != *"columns in agent_ops_docs"* ]]'
rm -f "${T:?}/sql"
out="$(FAKE_FOREIGN=1 "$SCRIPT" 2>&1)"; rc=$?
check "database of an agent refused" '[[ $rc -eq 2 && "$out" == *"data of an agent"* ]] && ! grep -q "CREATE SCHEMA" "$T/sql"'
for missing in plant_db agent_ops_docs agent_ops_news; do
  reset
  out="$(FAKE_MISSING=$missing "$SCRIPT" 2>&1)"; rc=$?
  check "missing source database $missing -> stop before any change" '[[ $rc -eq 1 && "$out" == *"$missing does not exist"* ]] && ! grep -qE "CREATE|GRANT" "$T/sql"'
done

reset; printf "$BASE" | grep -v CVE_DB > "$T/.env"
out="$("$SCRIPT" 2>&1)"; rc=$?
check "CVE_DB empty -> the main database" '[[ $rc -eq 0 && "$out" == *"columns in main_db"* ]]'

for line in HIVE_DB=main_db HIVE_DB=plant_db HIVE_DB=agent_ops_docs HIVE_DB=agent_ops_news HIVE_DB=postgres 'HIVE_DB=x;drop' \
  HIVE_WRITER_USER=owner HIVE_WRITER_USER=postgres HIVE_READER_USER=hive_writer HIVE_SOURCE_USER=hive_reader \
  HIVE_SOURCE_USER=cve_agent HIVE_SOURCE_USER=docs_findings_reader HIVE_READER_USER=dash HIVE_READER_USER=news_agent \
  HIVE_WRITER_USER=docs_agent HIVE_WRITER_USER=Bad-Name \
  HIVE_WRITER_USER=cve_risk_owner HIVE_READER_USER=cve_risk_owner HIVE_SOURCE_USER=cve_risk_owner; do
  reset; { printf "$BASE"; echo "$line"; } > "$T/.env"
  out="$("$SCRIPT" 2>&1)"; rc=$?
  check "$line refused before docker" '[[ $rc -eq 2 && ! -e "$T/argv" ]]'
done
for key in HIVE_WRITER_PASSWORD HIVE_READER_PASSWORD HIVE_SOURCE_PASSWORD; do
  reset; { printf "$BASE"; echo "$key="; } > "$T/.env"
  out="$("$SCRIPT" 2>&1)"; rc=$?
  check "missing $key -> stop before docker" '[[ $rc -eq 1 && "$out" == *"$key"* && ! -e "$T/argv" ]]'
done
reset; { printf "$BASE"; echo 'HIVE_READER_PASSWORD=S3CRET$x'; } > "$T/.env"
out="$("$SCRIPT" 2>&1)"; rc=$?
check "password Compose would read differently -> stop, not shown" '[[ $rc -eq 1 && "$out" == *"hex password"* && "$out" != *S3CRET* && ! -e "$T/argv" ]]'
{ printf "$BASE"; echo 'HIVE_READER_PASSWORD=S3CRET-a'; } > "$T/.env"
out="$("$SCRIPT" 2>&1)"; rc=$?
check "same password for two roles -> warning" '[[ $rc -eq 0 && "$out" == *"warning: HIVE_WRITER_PASSWORD and HIVE_READER_PASSWORD are the same"* && "$out" != *S3CRET* ]]'
out="$("$SCRIPT" somedb 2>&1)"; rc=$?
check "arguments -> usage" '[[ $rc -eq 2 && "$out" == usage:* ]]'

echo "create-hive-db: passed $pass, failed $fail"
[[ $fail -eq 0 ]]
