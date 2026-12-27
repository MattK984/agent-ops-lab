#!/usr/bin/env bash
# Create the news digest's database, schema and role (PROJ-14, docs/news-digest/README.md):
#   ops/create-news-db.sh
# Reads NEWS_DB, NEWS_AGENT_USER and NEWS_AGENT_PASSWORD from .env.
#
# Guardrails:
#   - refuses the main database, an estate's database, the shared memory's and the Postgres system databases: the role file
#     takes CONNECT from PUBLIC, which would lock the CVE agent out.
#   - refuses the owner and the other roles of this stack: the role file sets password and attributes.
#   - schema and role run in one transaction: fully applied or unchanged.
#   - safe to run twice: both files are idempotent. A second run sets the password from .env.
#   - the password goes to psql on stdin, never on a command line and never into the output.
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

# psql as the owner inside the postgres container; $1 = database, SQL on stdin
owner_psql() {
  local target="$1"
  shift
  "$DOCKER" compose exec -T postgres sh -c \
    'db="$1"; shift; exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$db" "$@"' _ "$target" "$@"
}

[[ $# -eq 0 ]] || die "usage: $0 (settings come from .env)" 2
db="$(env_value NEWS_DB)"
db="${db:-agent_ops_news}"
user="$(env_value NEWS_AGENT_USER)"
user="${user:-news_agent}"
pw="$(env_value NEWS_AGENT_PASSWORD)"
main_db="$(env_value POSTGRES_DB)"
main_db="${main_db:-agent_ops}"
hive_db="$(env_value HIVE_DB)"

name='^[a-z][a-z0-9_]{0,30}$'
[[ "$db" =~ $name ]] || die "NEWS_DB: use a-z, 0-9 and _, starting with a letter, at most 31 characters" 2
[[ "$user" =~ $name ]] || die "NEWS_AGENT_USER: use a-z, 0-9 and _, starting with a letter, at most 31 characters" 2
case "$db" in
  "$main_db" | "$(env_value CVE_DB)" | "${hive_db:-agent_ops_hive}" | postgres | template0 | template1)
    die "refused: $db belongs to another part of this stack; choose another NEWS_DB" 2 ;;
esac
for key in POSTGRES_USER CVE_AGENT_USER DASHBOARD_DB_USER; do
  [[ "$user" != "$(env_value "$key")" ]] || die "refused: NEWS_AGENT_USER is the same role as $key" 2
done
for entry in HIVE_WRITER_USER:hive_writer HIVE_READER_USER:hive_reader HIVE_SOURCE_USER:hive_source_reader; do
  role="$(env_value "${entry%%:*}")"
  [[ "$user" != "${role:-${entry#*:}}" ]] || die "refused: NEWS_AGENT_USER is the same role as ${entry%%:*}" 2
done
# Migration 008: a person's login, no password from .env may ever end up on it
[[ "$user" != cve_risk_owner ]] || die "refused: NEWS_AGENT_USER is the login that accepts risks" 2
[[ -n "$pw" ]] || die "set NEWS_AGENT_PASSWORD in .env first (openssl rand -hex 24)"
# Compose would read these characters differently from this script
[[ "$pw" != *[\$\#\\]* ]] ||
  die "NEWS_AGENT_PASSWORD contains \$, # or \\: use a hex password (openssl rand -hex 24)"

cd "$REPO_DIR"
exists="$(owner_psql "$main_db" -At <<<"SELECT 1 FROM pg_database WHERE datname = '$db';")"
if [[ "$exists" == 1 ]]; then
  echo "database $db exists"
  estate="$(owner_psql "$db" -At <<<"SELECT 1 WHERE to_regnamespace('cve') IS NOT NULL OR to_regnamespace('hive') IS NOT NULL;")"
  [[ "$estate" != 1 ]] || die "refused: $db holds the CVE agent's data or the shared memory; choose another NEWS_DB" 2
else
  owner_psql "$main_db" <<<"CREATE DATABASE $db;"
  echo "database $db created"
fi
{
  printf "\\\\set agent_user '%s'\n\\\\set agent_pw '%s'\n" "$user" "$pw"
  for f in db/news/*.sql; do # sorted: schema, role
    printf '\n\\echo applying %s\n' "$f"
    cat "$f"
  done
} | owner_psql "$db" --single-transaction
echo "schema news and role $user applied to $db"
