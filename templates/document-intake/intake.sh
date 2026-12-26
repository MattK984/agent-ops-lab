#!/usr/bin/env bash
# Document intake template: the one command. See README.md.
#
#   ./intake.sh demo         start the demo and print the link of the review page
#   ./intake.sh review       start the page again and print a new link
#   ./intake.sh audit <id>   print the history of one proposal
#   ./intake.sh down         stop everything, keep the data
#   ./intake.sh reset        delete the data of the demo (asks first; --yes skips the question)
#
# Needs Docker with Compose and nothing else. Runs with bash 3.2 (macOS), so: no associative arrays, no
# ${x,,}, no mapfile, and no empty array under `set -u`.
# Exit codes: 0 done, 1 something failed, 2 wrong use.
set -euo pipefail

PROJECT="document-intake-demo"
PORT=4030

# No setting from outside may point this script at another project or change a password: `reset` deletes
for name in ${!COMPOSE_@} ${!INTAKE_@}; do unset "$name"; done
unset name CDPATH

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="$HERE/.intake"
ENV_FILE="$STATE/demo.env"
LOG="$STATE/last.log"
umask 077 # whatever is created here is for this user only

die() {
  echo "$1" >&2
  exit "${2:-1}"
}

usage() {
  echo "usage: ./intake.sh demo | review | audit <id> | down | reset [--yes]"
}

compose() {
  local env_file="$ENV_FILE"
  [[ -f "$env_file" ]] || env_file=/dev/null
  docker compose --project-name "$PROJECT" --project-directory "$HERE" --file "$HERE/compose.yaml" \
    --env-file "$env_file" "$@"
}

need_docker() {
  command -v docker >/dev/null 2>&1 || die "Docker is missing. Install it first: https://docs.docker.com/get-docker/"
  docker compose version >/dev/null 2>&1 || die "Docker Compose is missing. Install the Compose plugin of Docker."
  docker info >/dev/null 2>&1 || die "Docker does not answer. Start Docker and try again."
  mkdir -p "$STATE"
}

has_volume() { docker volume inspect "${PROJECT}_data" >/dev/null 2>&1; }

need_data() {
  [[ -f "$ENV_FILE" ]] && has_volume || die "There is no demo yet. Run ./intake.sh demo first."
}

# Run one step and keep its output for the case that it fails. $1 = what it does, the rest = the command
step() {
  local what="$1" reason
  shift
  if "$@" >"$LOG" 2>&1 </dev/null; then return 0; fi
  if grep -qiE "port is already allocated|address already in use|ports are not available" "$LOG"; then
    die "Port $PORT is used by another program. Stop that program and run the command again."
  fi
  reason="$(own_error)"
  [[ -z "$reason" ]] || die "Failed: $what. $reason"
  tail -n 15 "$LOG" >&2
  die "Failed: $what. The whole output is in $LOG"
}

# Our programs write one line "error: ..."
own_error() { sed -n 's/^error: //p' "$LOG" | tail -n 1; }

random_password() {
  local value
  value="$(head -c 24 /dev/urandom | od -An -v -tx1 | tr -dc '0-9a-f')"
  [[ ${#value} -eq 48 ]] || die "Could not create a random password."
  printf '%s' "$value"
}

# Written completely or not at all
create_passwords() {
  local owner worker review
  owner="$(random_password)"
  worker="$(random_password)"
  review="$(random_password)"
  {
    echo "# Passwords of the demo's database, created by intake.sh. Made for this computer only."
    echo "INTAKE_OWNER_PASSWORD=$owner"
    echo "INTAKE_WORKER_PASSWORD=$worker"
    echo "INTAKE_REVIEW_PASSWORD=$review"
  } >"$ENV_FILE.new"
  mv "$ENV_FILE.new" "$ENV_FILE"
}

start_database() { step "starting the database" compose up -d --wait database; }

page_up() {
  compose up -d --no-deps --force-recreate --wait review ||
    { compose logs --no-log-prefix --tail 20 review; return 1; }
}

# A new start makes a new access code. The page puts it into its own temporary file system
start_page() {
  local code
  step "starting the page" page_up
  code="$(compose exec -T review cat /tmp/access-code 2>"$LOG" </dev/null)" && [[ -n "$code" ]] ||
    die "Failed: reading the access code. The whole output is in $LOG"
  echo
  echo "Open this link on this computer and sign in:"
  echo "  http://127.0.0.1:$PORT/code?code=$code"
}

demo() {
  if [[ ! -f "$ENV_FILE" ]]; then
    ! has_volume || die "The passwords in $ENV_FILE are missing, but the demo's data is there. Run ./intake.sh reset, then ./intake.sh demo."
    create_passwords
  fi
  echo "Building the image. The first time takes a few minutes and needs the internet."
  step "building the image" compose build worker
  echo "Starting the database."
  start_database
  step "applying the database schema" compose run --rm --no-deps -T setup
  echo "Reading the documents."
  step "reading the documents" compose run --rm --no-deps -T worker python -m intake.worker
  sed -n 's/^intake: /  /p' "$LOG"
  start_page
  echo "Stop it with ./intake.sh down. The data stays."
}

audit() {
  local running code=0 reason
  running="$(compose ps --quiet --status running database 2>/dev/null </dev/null || true)"
  start_database
  compose run --rm --no-deps -T worker python -m intake.audit "$1" 2>"$LOG" </dev/null || code=$?
  reason="$(own_error)"
  # It was stopped before, so it is stopped again
  [[ -n "$running" ]] || step "stopping the database" compose down
  [[ $code -eq 0 ]] || die "${reason:-Failed: reading the history. The whole output is in $LOG}"
}

reset() {
  local answer=""
  if [[ "$1" != "--yes" ]]; then
    printf 'This deletes the demo with all its documents, proposals and decisions. Type yes to go on: '
    read -r answer || true
    [[ "$answer" == yes ]] || die "Nothing was deleted."
  fi
  step "deleting the data of the demo" compose down --volumes
  echo "The data of the demo is deleted. ./intake.sh demo starts again."
}

command="${1:-}"
case "$command" in
  -h | --help | help)
    usage
    exit 0
    ;;
  run | report | eval) die "$command comes with version 0.1" 2 ;;
  demo | review | down) [[ $# -eq 1 ]] || die "$(usage)" 2 ;;
  audit) [[ $# -eq 2 && "$2" =~ ^[0-9]+$ ]] || die "$(usage)" 2 ;;
  reset) [[ $# -eq 1 || ($# -eq 2 && "$2" == --yes) ]] || die "$(usage)" 2 ;;
  *) die "$(usage)" 2 ;;
esac

need_docker
case "$command" in
  demo) demo ;;
  review)
    need_data
    start_database
    start_page
    ;;
  audit)
    need_data
    audit "$2"
    ;;
  down)
    step "stopping the demo" compose down
    echo "Stopped. The data stays, ./intake.sh demo goes on with it."
    ;;
  reset) reset "${2:-}" ;;
esac
