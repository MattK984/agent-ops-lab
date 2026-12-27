#!/usr/bin/env bash
# Create the document triage's database, schema and roles (PROJ-15, docs/doc-triage/README.md):
#   ops/create-docs-db.sh
# Reads DOCS_DB, DOCS_AGENT_*, DOCS_APPROVER_* and DOCS_FINDINGS_* from .env. The two roles of the docs
# database go there; the read-only findings role goes to the plant database (CVE_DB, else POSTGRES_DB).
#
# Guardrails:
#   - refuses the databases of the other parts of this stack and the Postgres system databases: the role
#     file takes CONNECT from PUBLIC, which would lock their agents out.
#   - refuses if any two roles of this stack have the same name: the role files set password and
#     attributes, and no process may approve its own work.
#   - schema and roles run in one transaction: fully applied or unchanged.
#   - safe to run twice: all files are idempotent. A second run sets the passwords from .env.
#   - passwords go to psql on stdin, never on a command line and never into the output.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${AGENT_OPS_ENV_FILE:-$REPO_DIR/.env}"
DOCKER="${DOCKER:-docker}"

die() { echo "$1" >&2; exit "${2:-1}"; }

# Read one key from .env without sourcing it (strips quotes and whitespace; as in run-job.sh)
env_value() {
  local line
  [[ -r "$ENV_FILE" ]] || return 0
  line="$(grep -E "^[[:space:]]*$1=" "$ENV_FILE" | tail -n 1 || true)"
  line="${line#*=}"
  printf '%s' "${line//[[:space:]\"\']/}"
}

# The value or its default, as in compose.yaml
setting() {
  local value
  value="$(env_value "$1")"
  printf '%s' "${value:-$2}"
}

# psql as the owner inside the postgres container; $1 = database, SQL on stdin
owner_psql() {
  local target="$1"
  shift
  "$DOCKER" compose exec -T postgres sh -c \
    'db="$1"; shift; exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$db" "$@"' _ "$target" "$@"
}

psql_set() { printf "\\\\set %s '%s'\n" "$1" "$2"; }

[[ $# -eq 0 ]] || die "usage: $0 (settings come from .env)" 2
main_db="$(setting POSTGRES_DB agent_ops)"
plant_db="$(setting CVE_DB "$main_db")"
db="$(setting DOCS_DB agent_ops_docs)"

name='^[a-z][a-z0-9_]{0,30}$'
[[ "$db" =~ $name ]] || die "DOCS_DB: use a-z, 0-9 and _, starting with a letter, at most 31 characters" 2
case "$db" in
  "$main_db" | "$plant_db" | "$(setting NEWS_DB agent_ops_news)" | \
    "$(setting HIVE_DB agent_ops_hive)" | postgres | template0 | template1)
    die "refused: $db belongs to another part of this stack; choose another DOCS_DB" 2 ;;
esac

# cve_risk_owner (migration 008) is a person's login: no password from .env may ever end up on it
declare -A role_of=([postgres]="the Postgres superuser" [cve_risk_owner]="the login that accepts risks")
for entry in POSTGRES_USER: CVE_AGENT_USER: DASHBOARD_DB_USER: NEWS_AGENT_USER:news_agent \
  DOCS_AGENT_USER:docs_agent DOCS_APPROVER_USER:docs_approver DOCS_FINDINGS_USER:docs_findings_reader \
  HIVE_WRITER_USER:hive_writer HIVE_READER_USER:hive_reader HIVE_SOURCE_USER:hive_source_reader; do
  key="${entry%%:*}"
  role="$(setting "$key" "${entry#*:}")"
  if [[ "$key" == DOCS_* && ! "$role" =~ $name ]]; then
    die "$key: use a-z, 0-9 and _, starting with a letter, at most 31 characters" 2
  fi
  [[ -n "$role" ]] || continue
  [[ -z "${role_of[$role]:-}" || "$key" == POSTGRES_USER ]] ||
    die "refused: $key is the same role as ${role_of[$role]}" 2
  role_of[$role]="$key"
done

for key in DOCS_AGENT_PASSWORD DOCS_APPROVER_PASSWORD DOCS_FINDINGS_PASSWORD; do
  value="$(env_value "$key")"
  # Without the findings role the job still runs: its proposals say "findings not checked"
  [[ -n "$value" || "$key" == DOCS_FINDINGS_PASSWORD ]] ||
    die "set $key in .env first (openssl rand -hex 24)"
  # Compose would read these characters differently from this script
  [[ "$value" != *[\$\#\\]* ]] ||
    die "$key contains \$, # or \\: use a hex password (openssl rand -hex 24)"
done
agent="$(setting DOCS_AGENT_USER docs_agent)"
approver="$(setting DOCS_APPROVER_USER docs_approver)"
reader="$(setting DOCS_FINDINGS_USER docs_findings_reader)"
if [[ "$(env_value DOCS_AGENT_PASSWORD)" == "$(env_value DOCS_APPROVER_PASSWORD)" ]]; then
  echo "warning: DOCS_AGENT_PASSWORD and DOCS_APPROVER_PASSWORD are the same, so the triage job knows the approver's password; use two" >&2
fi

cd "$REPO_DIR"
exists="$(owner_psql "$main_db" -At <<<"SELECT 1 FROM pg_database WHERE datname = '$db';")"
if [[ "$exists" == 1 ]]; then
  echo "database $db exists"
  foreign="$(owner_psql "$db" -At <<<"SELECT 1 WHERE to_regnamespace('cve') IS NOT NULL OR to_regnamespace('news') IS NOT NULL OR to_regnamespace('hive') IS NOT NULL;")"
  [[ "$foreign" != 1 ]] || die "refused: $db holds the data of another agent; choose another DOCS_DB" 2
else
  owner_psql "$main_db" <<<"CREATE DATABASE $db;"
  echo "database $db created"
fi
{
  psql_set agent_user "$agent"
  psql_set agent_pw "$(env_value DOCS_AGENT_PASSWORD)"
  psql_set approver_user "$approver"
  psql_set approver_pw "$(env_value DOCS_APPROVER_PASSWORD)"
  for f in db/docs/*.sql; do # sorted: schema, roles
    printf '\n\\echo applying %s\n' "$f"
    cat "$f"
  done
} | owner_psql "$db" --single-transaction
echo "schema docs and roles $agent, $approver applied to $db"

if [[ -z "$(env_value DOCS_FINDINGS_PASSWORD)" ]]; then
  echo "DOCS_FINDINGS_PASSWORD is empty: no findings role, proposals will say \"findings not checked\""
  exit 0
fi
{
  psql_set reader_user "$reader"
  psql_set reader_pw "$(env_value DOCS_FINDINGS_PASSWORD)"
  cat db/roles/docs_findings_reader.sql
} | owner_psql "$plant_db" --single-transaction
echo "role $reader can read the findings in $plant_db"
