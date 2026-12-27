#!/usr/bin/env bash
# Start, stop and check the read-only dashboard (PROJ-13, docs/cve-triage/dashboard.md):
#   ops/dashboard.sh grant [bank] | build | up [bank] | status | down
#
# Guardrails:
#   - the page has no login, so it binds to this host's Tailscale address only. Without exactly one
#     address in 100.64.0.0/10 it does not start. There is no option for another address.
#   - `up` and `build` refuse (exit 3) while a container matches DASHBOARD_BUSY_FILTER.
#   - `up` starts nothing else: not Postgres, not a build.
#   - every session leaves one line with its peak memory in DASHBOARD_RAM_LOG, also if it ended by itself.
#   - passwords go to psql on stdin and to Compose from .env, never on a command line.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${AGENT_OPS_ENV_FILE:-$REPO_DIR/.env}"
DOCKER="${DOCKER:-docker}"
TAILSCALE="${TAILSCALE:-tailscale}"
NAME=agent-ops-dashboard
IMAGE=agent-ops-dashboard:local
PORT=4010

die() { echo "$1" >&2; exit "${2:-1}"; }
usage() { die "usage: $0 grant [bank] | build | up [bank] | status | down" 2; }

# Read one key from .env without sourcing it (strips quotes and whitespace; as in run-job.sh)
env_value() {
  local line
  [[ -r "$ENV_FILE" ]] || return 0
  line="$(grep -E "^[[:space:]]*$1=" "$ENV_FILE" | tail -n 1 || true)"
  line="${line#*=}"
  printf '%s' "${line//[[:space:]\"\']/}"
}

compose() { "$DOCKER" compose --env-file "$ENV_FILE" --profile dashboard "$@"; }

inspect() { "$DOCKER" container inspect -f "$1" "$NAME" 2>/dev/null; }
exists() { inspect '{{.Id}}' >/dev/null; }
running() { [[ "$(inspect '{{.State.Running}}')" == true ]]; }

require_login() {
  user="$(env_value DASHBOARD_DB_USER)"
  password="$(env_value DASHBOARD_DB_PASSWORD)"
  [[ -n "$user" && -n "$password" ]] ||
    die "DASHBOARD_DB_USER and DASHBOARD_DB_PASSWORD must be set in $ENV_FILE"
  # Compose reads these characters differently than this script (as in create-estate-db.sh)
  [[ "$user$password" != *[\$\#\\]* ]] ||
    die "DASHBOARD_DB_USER / DASHBOARD_DB_PASSWORD contain \$, # or \\: use a hex password (openssl rand -hex 24)"
}

require_postgres() {
  [[ -n "$(compose ps -q --status running postgres)" ]] ||
    die "Postgres is not running; start it first (docker compose up -d postgres)"
}

refuse_if_busy() {
  local filter found
  filter="$(env_value DASHBOARD_BUSY_FILTER)"
  [[ -n "$filter" ]] || return 0
  found="$("$DOCKER" ps -q --filter "$filter")" || die "cannot check DASHBOARD_BUSY_FILTER with docker ps"
  [[ -z "$found" ]] || die "refused: another heavy job is running on this server; try again when it is done" 3
}

# The one Tailscale address of this host (100.64.0.0/10)
private_address() {
  local line found=()
  while IFS= read -r line; do
    if [[ "$line" =~ ^100\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] &&
      ((10#${BASH_REMATCH[1]} >= 64 && 10#${BASH_REMATCH[1]} <= 127)) &&
      ((10#${BASH_REMATCH[2]} <= 255 && 10#${BASH_REMATCH[3]} <= 255)); then
      found+=("$line")
    fi
  done < <("$TAILSCALE" ip -4 2>/dev/null || true)
  [[ ${#found[@]} -eq 1 ]] ||
    die "refused: this host has no single Tailscale address (100.64.0.0/10); the page has no login and must stay private"
  printf '%s' "${found[0]}"
}

# The estate: from .env, or the bank on the main database
choose_estate() {
  local main_db
  main_db="$(env_value POSTGRES_DB)"
  main_db="${main_db:-agent_ops}"
  if [[ "$1" == bank ]]; then
    database="$main_db"
    inventory=/app/inventory/bank-estate.yaml
  else
    database="$(env_value CVE_DB)"
    database="${database:-$main_db}"
    inventory="$(env_value CVE_INVENTORY)"
    inventory="${inventory:-/app/inventory/bank-estate.yaml}"
  fi
}

# Write the peak memory of an ended session to the log, once per session
log_peak() {
  local session line peak file
  session="$(inspect '{{printf "%.12s" .Id}}@{{.State.FinishedAt}}')"
  line="$("$DOCKER" logs --tail 200 "$NAME" 2>&1 | grep -E '^dashboard: stopped ' | tail -n 1 || true)"
  peak=unknown
  [[ "$line" =~ peak_mib=([0-9]+) ]] && peak="${BASH_REMATCH[1]}"
  file="$(env_value DASHBOARD_RAM_LOG)"
  file="${file:-$HOME/dashboard-ram.log}"
  file="${file/#\~\//$HOME/}"
  last_peak="$peak"
  if ! grep -qsF "session=$session" "$file"; then
    printf '%s dashboard peak_mib=%s session=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$peak" "$session" >>"$file" ||
      die "cannot write the peak memory ($peak MiB) to $file"
  fi
}

# A session that ended by itself (time limit): log it. $1 = remove -> also clear the container away
finish_ended() {
  if exists && ! running; then
    log_peak
    [[ "${1:-}" != remove ]] || "$DOCKER" rm "$NAME" >/dev/null
  fi
}

print_address() {
  local started limit ends
  echo "dashboard: http://$(inspect '{{(index (index .HostConfig.PortBindings "3000/tcp") 0).HostIp}}'):$PORT"
  started="$(date -d "$(inspect '{{.State.StartedAt}}')" +%s)"
  limit="$(inspect '{{index .Config.Labels "agent-ops.max-seconds"}}')"
  ends=$((started + limit))
  echo "stops by itself at $(date -d "@$ends" '+%Y-%m-%d %H:%M %Z') ($(((ends - $(date +%s)) / 60)) min left)"
}

grant() {
  local owner agent
  require_login
  [[ "$user" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die "invalid DASHBOARD_DB_USER: use a-z, 0-9 and _"
  owner="$(env_value POSTGRES_USER)"
  agent="$(env_value CVE_AGENT_USER)"
  # The file takes rights away from the role it names. That must never hit the owner or the agent.
  [[ "$user" != "$owner" && "$user" != "$agent" && "$user" != postgres ]] ||
    die "refused: DASHBOARD_DB_USER must be a role of its own, not the owner or the agent"
  # It would also set a password from .env on the login that accepts risks, and switch it on
  [[ "$user" != cve_risk_owner ]] ||
    die "refused: DASHBOARD_DB_USER must not be cve_risk_owner, the login that accepts risks"
  choose_estate "$1"
  require_postgres
  {
    printf "\\\\set reader_user '%s'\n\\\\set reader_pw '%s'\n" "$user" "$password"
    cat db/roles/dashboard_reader.sql
  } | compose exec -T postgres sh -c \
    'exec psql -X -q -v ON_ERROR_STOP=1 --single-transaction -U "$POSTGRES_USER" -d "$1" -f -' _ "$database"
  echo "role $user can read database $database"
}

up() {
  local address i log
  if exists && running; then
    echo "already running"
    print_address
    return
  fi
  finish_ended remove
  require_login
  address="$(private_address)"
  refuse_if_busy
  require_postgres
  "$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1 || die "the image is missing; run $0 build first"
  choose_estate "$1"
  DASHBOARD_BIND="$address" CVE_DB="$database" CVE_INVENTORY="$inventory" \
    compose up -d --no-deps --no-build --pull never dashboard
  # The app refuses a role that can write: do not print an address for a page that is not there
  for ((i = 0; i < ${DASHBOARD_WAIT:-30}; i++)); do
    running || die "the dashboard stopped at its start: $("$DOCKER" logs --tail 5 "$NAME" 2>&1)"
    log="$("$DOCKER" logs "$NAME" 2>&1)"
    if [[ "$log" == *"dashboard: ready"* ]]; then
      print_address
      return
    fi
    sleep 1
  done
  print_address
  echo "warning: the dashboard has not reported ready yet; see: docker logs $NAME" >&2
}

status() {
  local memory
  if ! exists; then
    echo "not running"
  elif running; then
    echo "running"
    print_address
    memory="$("$DOCKER" exec "$NAME" cat /sys/fs/cgroup/memory.current /sys/fs/cgroup/memory.peak 2>/dev/null |
      awk '{printf "%s%.0f MiB", (NR > 1 ? ", peak " : ""), $1 / 1048576}' || true)"
    echo "memory: ${memory:-unknown}"
  else
    finish_ended
    echo "not running (last session: peak $last_peak MiB)"
  fi
}

down() {
  if ! exists; then
    echo "not running"
    return
  fi
  ! running || "$DOCKER" stop "$NAME" >/dev/null
  finish_ended remove
  echo "stopped, peak memory $last_peak MiB"
}

# Without this, a missing docker would look like "not running"
need_docker() { command -v "$DOCKER" >/dev/null || die "docker is not installed on this host"; }

cd "$REPO_DIR"
case "$#:${1:-}:${2:-}" in
  1:grant: | 2:grant:bank) need_docker; grant "${2:-}" ;;
  1:build:)
    need_docker
    refuse_if_busy
    compose build dashboard
    ;;
  1:up: | 2:up:bank) need_docker; up "${2:-}" ;;
  1:status:) need_docker; status ;;
  1:down:) need_docker; down ;;
  *) usage ;;
esac
