#!/usr/bin/env bash
# Create the shared memory's database, schema and roles (PROJ-16, docs/hive/README.md):
#   ops/create-hive-db.sh
# Reads HIVE_DB, HIVE_WRITER_*, HIVE_READER_* and HIVE_SOURCE_* from .env. Writer and reader go to the hive
# database; the read-only source role goes to the plant (CVE_DB, else POSTGRES_DB), docs and news databases.
#
# Guardrails:
#   - refuses the databases of the other parts of this stack and the Postgres system databases: the role
#     file takes CONNECT from PUBLIC, which would lock their agents out.
#   - refuses if any two roles of this stack have the same name: the role files set password and
#     attributes, and the program that answers questions must not be able to write.
#   - stops before any change if one of the three source databases is missing.
#   - each file set runs in one transaction: fully applied or unchanged.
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
docs_db="$(setting DOCS_DB agent_ops_docs)"
news_db="$(setting NEWS_DB agent_ops_news)"
db="$(setting HIVE_DB agent_ops_hive)"

name='^[a-z][a-z0-9_]{0,30}$'
[[ "$db" =~ $name ]] || die "HIVE_DB: use a-z, 0-9 and _, starting with a letter, at most 31 characters" 2
case "$db" in
  "$main_db" | "$plant_db" | "$docs_db" | "$news_db" | postgres | template0 | template1)
    die "refused: $db belongs to another part of this stack; choose another HIVE_DB" 2 ;;
esac

# cve_risk_owner (migration 008) is a person's login: no password from .env may ever end up on it
declare -A role_of=([postgres]="the Postgres superuser" [cve_risk_owner]="the login that accepts risks")
for entry in POSTGRES_USER: CVE_AGENT_USER: DASHBOARD_DB_USER: NEWS_AGENT_USER:news_agent \
  DOCS_AGENT_USER:docs_agent DOCS_APPROVER_USER:docs_approver DOCS_FINDINGS_USER:docs_findings_reader \
  HIVE_WRITER_USER:hive_writer HIVE_READER_USER:hive_reader HIVE_SOURCE_USER:hive_source_reader; do
  key="${entry%%:*}"
  role="$(setting "$key" "${entry#*:}")"
  if [[ "$key" == HIVE_* && ! "$role" =~ $name ]]; then
    die "$key: use a-z, 0-9 and _, starting with a letter, at most 31 characters" 2
  fi
  [[ -n "$role" ]] || continue
  [[ -z "${role_of[$role]:-}" || "$key" == POSTGRES_USER ]] ||
    die "refused: $key is the same role as ${role_of[$role]}" 2
  role_of[$role]="$key"
done

declare -A password_of=()
for key in HIVE_WRITER_PASSWORD HIVE_READER_PASSWORD HIVE_SOURCE_PASSWORD; do
  value="$(env_value "$key")"
  [[ -n "$value" ]] || die "set $key in .env first (openssl rand -hex 24)"
  # Compose would read these characters differently from this script
  [[ "$value" != *[\$\#\\]* ]] ||
    die "$key contains \$, # or \\: use a hex password (openssl rand -hex 24)"
  [[ -z "${password_of[$value]:-}" ]] ||
    echo "warning: ${password_of[$value]} and $key are the same, so one program knows the other's password; use three" >&2
  password_of[$value]="$key"
done
writer="$(setting HIVE_WRITER_USER hive_writer)"
reader="$(setting HIVE_READER_USER hive_reader)"
source_reader="$(setting HIVE_SOURCE_USER hive_source_reader)"

cd "$REPO_DIR"
database_exists() {
  [[ "$(owner_psql "$main_db" -At <<<"SELECT 1 FROM pg_database WHERE datname = '$1';")" == 1 ]]
}
for entry in "$plant_db:ops/create-estate-db.sh" "$docs_db:ops/create-docs-db.sh" "$news_db:ops/create-news-db.sh"; do
  database_exists "${entry%%:*}" ||
    die "the source database ${entry%%:*} does not exist; create it first (${entry#*:})"
done
if database_exists "$db"; then
  echo "database $db exists"
  foreign="$(owner_psql "$db" -At <<<"SELECT 1 WHERE to_regnamespace('cve') IS NOT NULL OR to_regnamespace('docs') IS NOT NULL OR to_regnamespace('news') IS NOT NULL;")"
  [[ "$foreign" != 1 ]] || die "refused: $db holds the data of an agent; choose another HIVE_DB" 2
else
  owner_psql "$main_db" <<<"CREATE DATABASE $db;"
  echo "database $db created"
fi
{
  psql_set writer_user "$writer"
  psql_set writer_pw "$(env_value HIVE_WRITER_PASSWORD)"
  psql_set reader_user "$reader"
  psql_set reader_pw "$(env_value HIVE_READER_PASSWORD)"
  for f in db/hive/*.sql; do # sorted: schema, roles
    printf '\n\\echo applying %s\n' "$f"
    cat "$f"
  done
} | owner_psql "$db" --single-transaction
echo "schema hive and roles $writer, $reader applied to $db"

for entry in "$plant_db:cve" "$docs_db:docs" "$news_db:news"; do
  {
    psql_set reader_user "$source_reader"
    psql_set reader_pw "$(env_value HIVE_SOURCE_PASSWORD)"
    cat "db/roles/hive_source_reader_${entry#*:}.sql"
  } | owner_psql "${entry%%:*}" --single-transaction
  echo "role $source_reader can read the needed columns in ${entry%%:*}"
done
