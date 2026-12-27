#!/usr/bin/env bash
# Create and migrate the database of one estate (PROJ-11, docs/cve-triage/plant-estate.md):
#   ops/create-estate-db.sh agent_ops_plant
# Then set CVE_DB=<database> and CVE_INVENTORY in .env.
#
# Guardrails:
#   - refuses the main database (POSTGRES_DB), the shared memory's (HIVE_DB) and the Postgres system databases.
#   - schema and migrations run in one transaction: the database ends up fully migrated or unchanged.
#   - safe to run twice: a database that already has the schema is left alone. Re-applying migration
#     006 would fail on stored approvals, so later migrations are applied by hand, as on the main one.
#   - refuses cve_risk_owner as the agent's role: that login belongs to a person (migration 008).
#   - the agent password goes to psql on stdin, never on a command line and never into the output.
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

[[ $# -eq 1 ]] || die "usage: $0 <database>" 2
db="$1"
[[ "$db" =~ ^[a-z][a-z0-9_]{0,30}$ ]] ||
  die "invalid database name: use a-z, 0-9 and _, starting with a letter, at most 31 characters" 2
main_db="$(env_value POSTGRES_DB)"
main_db="${main_db:-agent_ops}"
[[ "$db" != "$main_db" ]] ||
  die "refused: $db is the main database (POSTGRES_DB); choose another name for the estate" 2
hive_db="$(env_value HIVE_DB)"
[[ "$db" != "${hive_db:-agent_ops_hive}" ]] ||
  die "refused: $db is the database of the shared memory (HIVE_DB)" 2
case "$db" in
  postgres | template0 | template1) die "refused: $db is a Postgres system database" 2 ;;
esac

agent_user="$(env_value CVE_AGENT_USER)"
agent_pw="$(env_value CVE_AGENT_PASSWORD)"
[[ -n "$agent_user" && -n "$agent_pw" ]] ||
  die "CVE_AGENT_USER and CVE_AGENT_PASSWORD must be set in $ENV_FILE"
[[ "$agent_user" != cve_risk_owner ]] ||
  die "refused: CVE_AGENT_USER must not be cve_risk_owner, the login that accepts risks" 2
# Compose reads these characters differently than this script. The role is shared by all estates,
# so a misread password would lock the running agent out.
[[ "$agent_user$agent_pw" != *[\$\#\\]* ]] ||
  die "CVE_AGENT_USER / CVE_AGENT_PASSWORD contain \$, # or \\: use a hex password (openssl rand -hex 24)"

cd "$REPO_DIR"
exists="$(owner_psql "$main_db" -At <<<"SELECT 1 FROM pg_database WHERE datname = '$db';")"
if [[ "$exists" == 1 ]]; then
  echo "database $db exists"
else
  owner_psql "$main_db" <<<"CREATE DATABASE $db;"
  echo "database $db created"
fi

# A view of migration 007: present only if the transaction below has committed. It does not say whether
# later migrations are there; on an existing database those are applied by hand.
migrated="$(owner_psql "$db" -At <<<"SELECT 1 WHERE to_regclass('cve.analysis_tiers') IS NOT NULL;")"
if [[ "$migrated" == 1 ]]; then
  echo "schema cve already migrated in $db, nothing changed; apply migrations after 007 by hand (each file's header has the command)"
  exit 0
fi
{
  printf "\\\\set agent_user '%s'\n\\\\set agent_pw '%s'\n" "$agent_user" "$agent_pw"
  cat db/init/001_cve_memory.sql
  for f in db/migrations/*.sql; do # sorted: 002, 003, ...
    printf '\n\\echo applying %s\n' "$f"
    cat "$f"
  done
} | owner_psql "$db" --single-transaction
echo "schema and migrations applied to $db; next: set CVE_DB=$db in .env"
