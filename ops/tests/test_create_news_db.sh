#!/usr/bin/env bash
# Offline tests for ops/create-news-db.sh (fake docker, temp .env). Called by test_run_job.sh in CI.
#   bash ops/tests/test_create_news_db.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/../create-news-db.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
export AGENT_OPS_ENV_FILE="$T/.env" DOCKER="$T/docker"
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; sql="$(cat)"
echo "$*" >> "$d/argv"; printf '%s\n' "$sql" >> "$d/sql"
case "$sql" in
  *"FROM pg_database WHERE datname = 'agent_ops_news'"*) cat "$d/exists" 2>/dev/null ;;
  "CREATE DATABASE agent_ops_news;") echo 1 > "$d/exists" ;;
  *"to_regnamespace('cve')"*) printf '%s' "${FAKE_ESTATE:-}" ;;
  *"CREATE SCHEMA IF NOT EXISTS news"*) exit "${FAKE_APPLY_RC:-0}" ;;
esac
exit 0
FAKE
chmod +x "$DOCKER"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; fi; }
reset() { rm -f "$T/argv" "$T/sql" "$T/exists"; }
BASE='POSTGRES_USER=owner\nPOSTGRES_DB=main_db\nCVE_DB=plant_db\nCVE_AGENT_USER=cve_agent\nNEWS_AGENT_PASSWORD="S3CRET-pw"\n'

printf "$BASE" > "$T/.env"
out="$("$SCRIPT" 2>&1)"; rc=$?
check "first run creates and applies, with default names" '[[ $rc -eq 0 && "$out" == *"database agent_ops_news created"* && "$out" == *"role news_agent applied to agent_ops_news" ]]'
check "schema before role" '[[ "$(grep -oE "^.echo applying db/news/[0-9]+" "$T/sql" | grep -oE "[0-9]+$" | tr "\n" " ")" == "001 002 " ]]'
check "role and password reach psql on stdin" 'grep -qx "\\\\set agent_user .news_agent." "$T/sql" && grep -qx "\\\\set agent_pw .S3CRET-pw." "$T/sql"'
check "password never in the arguments or the output" '! grep -q S3CRET "$T/argv" && [[ "$out" != *S3CRET* ]]'
check "one transaction, as the owner" 'grep -q -- "agent_ops_news --single-transaction" "$T/argv" && grep -q "POSTGRES_USER" "$T/argv"'
out="$("$SCRIPT" 2>&1)"; rc=$?
check "second run applies again, creates nothing" '[[ $rc -eq 0 && "$out" == *"database agent_ops_news exists"* && $(grep -c "^CREATE DATABASE" "$T/sql") -eq 1 ]]'
out="$(FAKE_APPLY_RC=3 "$SCRIPT" 2>&1)"; rc=$?
check "failed apply -> failure, no success line" '[[ $rc -ne 0 && "$out" != *"applied to"* ]]'
rm -f "$T/sql"
out="$(FAKE_ESTATE=1 "$SCRIPT" 2>&1)"; rc=$?
check "database with the cve schema refused" '[[ $rc -eq 2 && "$out" == *"CVE agent"* ]] && ! grep -q "CREATE SCHEMA" "$T/sql"'

for line in NEWS_DB=main_db NEWS_DB=plant_db NEWS_DB=agent_ops_hive NEWS_DB=postgres 'NEWS_DB=x;drop' NEWS_AGENT_USER=owner NEWS_AGENT_USER=cve_agent NEWS_AGENT_USER=hive_reader NEWS_AGENT_USER=Bad-Name NEWS_AGENT_USER=cve_risk_owner; do
  reset; { printf "$BASE"; echo "$line"; } > "$T/.env"
  out="$("$SCRIPT" 2>&1)"; rc=$?
  check "$line refused before docker" '[[ $rc -eq 2 && ! -e "$T/argv" ]]'
done
reset; printf 'POSTGRES_DB=main_db\n' > "$T/.env"
out="$("$SCRIPT" 2>&1)"; rc=$?
check "missing password -> stop before docker" '[[ $rc -eq 1 && "$out" == *NEWS_AGENT_PASSWORD* && ! -e "$T/argv" ]]'
printf 'NEWS_AGENT_PASSWORD=S3CRET$x\n' > "$T/.env"
out="$("$SCRIPT" 2>&1)"; rc=$?
check "password compose would read differently -> stop, not shown" '[[ $rc -eq 1 && "$out" == *"hex password"* && "$out" != *S3CRET* && ! -e "$T/argv" ]]'
out="$("$SCRIPT" somedb 2>&1)"; rc=$?
check "arguments -> usage" '[[ $rc -eq 2 && "$out" == usage:* ]]'

echo "create-news-db: passed $pass, failed $fail"
[[ $fail -eq 0 ]]
