#!/usr/bin/env bash
# Start, stop and check the approver of the document triage (PROJ-15, docs/doc-triage/README.md):
#   ops/doc-approver.sh up | down | status
#
# Guardrails:
#   - the kill switch wins: `up` refuses while AGENT_OPS_SCHEDULE is not "on", and ops/schedule.sh off
#     calls `down`. This service is the one exception to CODING_STANDARDS.md no. 6.
#   - `up` names the settings that are missing and starts nothing else: not Postgres, not a build.
#   - `down` needs only the container name, not a complete .env.
#   - after a crash or reboot Docker starts the approver again, after `down` it does not.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${AGENT_OPS_ENV_FILE:-$REPO_DIR/.env}"
DOCKER="${DOCKER:-docker}"
NAME=agent-ops-doc-approver
SERVICE=doc-approver

die() { echo "$1" >&2; exit "${2:-1}"; }

# Read one key from .env without sourcing it (strips quotes and whitespace; as in run-job.sh)
env_value() {
  local line
  [[ -r "$ENV_FILE" ]] || return 0
  line="$(grep -E "^[[:space:]]*$1=" "$ENV_FILE" | tail -n 1 || true)"
  line="${line#*=}"
  printf '%s' "${line//[[:space:]\"\']/}"
}

up() {
  local flag key missing=()
  flag="$(env_value AGENT_OPS_SCHEDULE)"
  flag="${flag,,}"
  [[ "$flag" == on ]] ||
    die "refused: AGENT_OPS_SCHEDULE=${flag:-off}; switch it on first (ops/schedule.sh on)"
  for key in DOCS_APPROVER_PASSWORD DOCS_BOT_TOKEN DOCS_APPROVER_ID DOCS_APPROVER_CHAT_ID; do
    [[ -n "$(env_value "$key")" ]] || missing+=("$key")
  done
  [[ ${#missing[@]} -eq 0 ]] || die "refused: not set in .env: ${missing[*]}"
  "$DOCKER" compose --env-file "$ENV_FILE" --profile approver up -d --no-deps --no-build "$SERVICE"
  echo "approver started; check: $0 status"
}

down() {
  local out
  if out="$("$DOCKER" stop "$NAME" 2>&1)"; then
    echo "approver stopped"
  elif [[ "$out" == *"No such container"* ]]; then
    echo "approver not running"
  else
    die "the approver could not be stopped: $out"
  fi
}

status() {
  local state
  if state="$("$DOCKER" container inspect -f '{{.State.Status}} since {{.State.StartedAt}}, restarts: {{.RestartCount}}' "$NAME" 2>&1)"; then
    echo "approver: $state"
    "$DOCKER" logs --tail 5 "$NAME" 2>&1
  elif [[ "$state" == *"No such container"* ]]; then
    echo "approver: not running"
  else
    die "the approver could not be checked: $state"
  fi
}

cd "$REPO_DIR"
case "$#:${1:-}" in
  1:up) up ;;
  1:down) down ;;
  1:status) status ;;
  *) die "usage: $0 up|down|status" 2 ;;
esac
