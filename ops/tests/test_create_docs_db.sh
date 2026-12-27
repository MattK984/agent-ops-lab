#!/usr/bin/env bash
# Offline tests for ops/create-docs-db.sh (fake docker, temp .env). Called by test_run_job.sh in CI.
#   bash ops/tests/test_create_docs_db.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/../create-docs-db.sh"
T="$(mktemp -d)"; trap 'rm -rf "${T:?}"' EXIT
export AGENT_OPS_ENV_FILE="$T/.env" DOCKER="$T/docker"
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; sql="$(cat)"
echo "$*" >> "$d/argv"; printf '%s\n' "$sql" >> "$d/sql"
case "$sql" in
  *"FROM pg_database WHERE datname = 'agent_ops_docs'"*) cat "$d/exists" 2>/dev/null ;;
  "CREATE DATABASE agent_ops_docs;") echo 1 > "$d/exists" ;;
  *"to_regnamespace('cve')"*) printf '%s' "${FAKE_FOREIGN:-}" ;;
  *"CREATE SCHEMA IF NOT EXISTS docs"*) exit "${FAKE_APPLY_RC:-0}" ;;
  *reader_user*) exit "${FAKE_READER_RC:-0}" ;;
esac
exit 0
FAKE
chmod +x "$DOCKER"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; echo "  rc=${rc:-} out=${out:-}"; fi; }
reset() { rm -f "${T:?}/argv" "${T:?}/sql" "${T:?}/exists"; }
BASE='POSTGRES_USER=owner\nPOSTGRES_DB=main_db\nCVE_DB=plant_db\nCVE_AGENT_USER=cve_agent\nDASHBOARD_DB_USER=dash\nDOCS_AGENT_PASSWORD="S3CRET-a"\nDOCS_APPROVER_PASSWORD=S3CRET-b\nDOCS_FINDINGS_PASSWORD=S3CRET-c\n'

printf "$BASE" > "$T/.env"
out="$("$SCRIPT" 2>&1)"; rc=$?
check "first run creates and applies, with default names" '[[ $rc -eq 0 && "$out" == *"database agent_ops_docs created"*"roles docs_agent, docs_approver applied to agent_ops_docs"*"role docs_findings_reader can read the findings in plant_db" ]]'
check "schema before roles" '[[ "$(grep -oE "^.echo applying db/docs/[0-9]+" "$T/sql" | grep -oE "[0-9]+$" | tr "\n" " ")" == "001 002 " ]]'
for line in "agent_user docs_agent" "agent_pw S3CRET-a" "approver_user docs_approver" "approver_pw S3CRET-b" "reader_user docs_findings_reader" "reader_pw S3CRET-c"; do
  check "'${line%% *}' reaches psql on stdin" 'grep -qx "\\\\set ${line%% *} .${line#* }." "$T/sql"'
done
check "passwords never in the arguments or the output" '! grep -q S3CRET "$T/argv" && [[ "$out" != *S3CRET* ]]'
check "each file in one transaction, in its own database" 'grep -q -- "agent_ops_docs --single-transaction" "$T/argv" && grep -q -- "plant_db --single-transaction" "$T/argv"'
check "nothing else goes to the plant database" '[[ $(grep -c " plant_db" "$T/argv") -eq 1 ]]'
out="$("$SCRIPT" 2>&1)"; rc=$?
check "second run applies again, creates nothing" '[[ $rc -eq 0 && "$out" == *"database agent_ops_docs exists"* && $(grep -c "^CREATE DATABASE" "$T/sql") -eq 1 ]]'
out="$(FAKE_APPLY_RC=3 "$SCRIPT" 2>&1)"; rc=$?
check "failed apply -> failure, no success line" '[[ $rc -ne 0 && "$out" != *"applied to"* ]]'
out="$(FAKE_READER_RC=3 "$SCRIPT" 2>&1)"; rc=$?
check "failed findings role -> failure" '[[ $rc -ne 0 && "$out" != *"can read the findings"* ]]'
rm -f "${T:?}/sql"
out="$(FAKE_FOREIGN=1 "$SCRIPT" 2>&1)"; rc=$?
check "database of another agent refused" '[[ $rc -eq 2 && "$out" == *"another agent"* ]] && ! grep -q "CREATE SCHEMA" "$T/sql"'

reset; printf "$BASE" | grep -v "CVE_DB\|FINDINGS_PASSWORD" > "$T/.env"
out="$("$SCRIPT" 2>&1)"; rc=$?
check "no findings password -> said so, exit 0, no findings role" '[[ $rc -eq 0 && "$out" == *"findings not checked"* ]] && ! grep -q reader_user "$T/sql"'
echo 'DOCS_FINDINGS_PASSWORD=x' >> "$T/.env"
out="$("$SCRIPT" 2>&1)"; rc=$?
check "CVE_DB empty -> the main database" '[[ "$out" == *"findings in main_db" ]]'

for line in DOCS_DB=main_db DOCS_DB=plant_db DOCS_DB=agent_ops_news DOCS_DB=agent_ops_hive DOCS_DB=postgres 'DOCS_DB=x;drop' \
  DOCS_AGENT_USER=owner DOCS_AGENT_USER=postgres DOCS_AGENT_USER=cve_agent DOCS_APPROVER_USER=docs_agent \
  DOCS_APPROVER_USER=news_agent DOCS_APPROVER_USER=hive_writer DOCS_FINDINGS_USER=dash DOCS_FINDINGS_USER=docs_approver \
  CVE_AGENT_USER=owner DOCS_AGENT_USER=Bad-Name DOCS_AGENT_USER=cve_risk_owner \
  DOCS_APPROVER_USER=cve_risk_owner DOCS_FINDINGS_USER=cve_risk_owner; do
  reset; { printf "$BASE"; echo "$line"; } > "$T/.env"
  out="$("$SCRIPT" 2>&1)"; rc=$?
  check "$line refused before docker" '[[ $rc -eq 2 && ! -e "$T/argv" ]]'
done
reset; printf "$BASE" | sed "s/=owner/=postgres/" > "$T/.env"
out="$("$SCRIPT" 2>&1)"; rc=$?
check "an owner called postgres is fine" '[[ $rc -eq 0 ]]'
for key in DOCS_AGENT_PASSWORD DOCS_APPROVER_PASSWORD; do
  reset; { printf "$BASE"; echo "$key="; } > "$T/.env"
  out="$("$SCRIPT" 2>&1)"; rc=$?
  check "missing $key -> stop before docker" '[[ $rc -eq 1 && "$out" == *"$key"* && ! -e "$T/argv" ]]'
done
reset; { printf "$BASE"; echo 'DOCS_FINDINGS_PASSWORD=S3CRET$x'; } > "$T/.env"
out="$("$SCRIPT" 2>&1)"; rc=$?
check "password Compose would read differently -> stop, not shown" '[[ $rc -eq 1 && "$out" == *"hex password"* && "$out" != *S3CRET* && ! -e "$T/argv" ]]'
{ printf "$BASE"; echo 'DOCS_APPROVER_PASSWORD=S3CRET-a'; } > "$T/.env"
out="$("$SCRIPT" 2>&1)"; rc=$?
check "same password for both roles -> warning" '[[ $rc -eq 0 && "$out" == *"warning: DOCS_AGENT_PASSWORD and DOCS_APPROVER_PASSWORD are the same"* && "$out" != *S3CRET* ]]'
out="$("$SCRIPT" somedb 2>&1)"; rc=$?
check "arguments -> usage" '[[ $rc -eq 2 && "$out" == usage:* ]]'

echo "create-docs-db: passed $pass, failed $fail"
[[ $fail -eq 0 ]]
