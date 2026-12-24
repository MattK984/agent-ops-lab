#!/usr/bin/env bash
# Run one scheduled agent-ops job. Called by agent-ops-job@<job>.service (systemd),
# or by hand for a test: ops/run-job.sh cve-triage-daily [--force]
#
# Guardrails:
#   - kill switch: AGENT_OPS_SCHEDULE in .env must be "on", otherwise the job is
#     skipped (exit 0, one log line). --force runs it anyway (manual test only).
#   - allow-list: only the jobs in the case block below can run; no free-form commands.
#   - one job at a time: a host-wide lock, so a manual run and a timer never overlap
#     on the shared VPS (memory limits assume a single agent container); a second job
#     waits up to AGENT_OPS_LOCK_WAIT seconds (default 1800) for the first.
#   - failure alert: a failed job sends one plain Telegram message from the host (curl),
#     so it also fires when the container cannot start. Token never on the command line.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${AGENT_OPS_ENV_FILE:-$REPO_DIR/.env}"
LOCK_FILE="${AGENT_OPS_LOCK_FILE:-/tmp/agent-ops-jobs.lock}"
DOCKER="${DOCKER:-docker}"
CURL="${CURL:-curl}"

log() { printf '%s agent-ops %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }

# Read one key from .env without sourcing it (strips quotes and whitespace)
env_value() {
  local line
  [[ -r "$ENV_FILE" ]] || return 0
  line="$(grep -E "^[[:space:]]*$1=" "$ENV_FILE" | tail -n 1 || true)"
  line="${line#*=}"
  printf '%s' "${line//[[:space:]\"\']/}"
}

notify_failure() {
  local token chat code
  token="$(env_value TELEGRAM_BOT_TOKEN)"
  chat="$(env_value TELEGRAM_CHAT_ID)"
  if [[ -z "$token" || -z "$chat" ]]; then
    log "job=$job alert=skipped reason=no-telegram-config"
    return 0
  fi
  # URL (with token) goes in via a curl config on stdin, not argv
  code="$("$CURL" -sS -m 20 -o /dev/null -w '%{http_code}' -K - \
    --data-urlencode "chat_id=$chat" \
    --data-urlencode "text=⚠️ agent-ops job $job failed on $(hostname) (exit $1, $2 s). Check: journalctl -t agent-ops-job -n 50" \
    <<<"url = \"https://api.telegram.org/bot${token}/sendMessage\"" 2>/dev/null || echo 000)"
  log "job=$job alert=sent http=$code"
}

job="${1:-}"
force="${2:-}"
if [[ -z "$job" ]]; then
  echo "usage: $0 <job> [--force]" >&2
  exit 2
fi

# Allow-list: job name -> compose arguments (after `docker compose run --rm -T`)
case "$job" in
  # daily run: alert only if the run has new or changed P1s (cve_triage/notify.py)
  # + backlog pass: AGENT_OPS_DEFERRED_CAP deferred pairs (default 40, 0 = off) after the run
  cve-triage-daily)
    dcap="$(env_value AGENT_OPS_DEFERRED_CAP)"
    [[ "$dcap" =~ ^[0-9]+$ ]] || dcap=40
    cmd=(-e TRIAGE_NOTIFY=p1 -e TRIAGE_PRINT_DIGEST=false -e "TRIAGE_DEFERRED_CAP=$dcap" cve-triage) ;;
  # weekly digest: current state + the week's activity, always delivered (cve_triage/weekly.py)
  cve-digest-weekly) cmd=(-e TRIAGE_NOTIFY=always -e TRIAGE_PRINT_DIGEST=false cve-triage python -m cve_triage.weekly) ;;
  # news digest (PROJ-14, docs/news-digest/README.md): daily collection without a model, Monday message
  news-collect-daily) cmd=(news-digest python -m news_digest.collect) ;;
  news-digest-weekly) cmd=(news-digest python -m news_digest.weekly) ;;
  # document triage (PROJ-15, docs/doc-triage/README.md): proposals only, nothing is released here
  docs-triage-daily) cmd=(doc-triage python -m doc_triage.run) ;;
  # shared memory (PROJ-16, docs/hive/README.md): reads the three databases, no model
  hive-sync-daily) cmd=(hive python -m hive.sync) ;;
  *)
    log "job=$job result=refused reason=unknown-job"
    exit 2
    ;;
esac

# Kill switch: read only this one key, never source the whole .env
flag="$(env_value AGENT_OPS_SCHEDULE)"
flag="${flag,,}"
flag="${flag:-off}"

if [[ "$flag" != "on" && "$force" != "--force" ]]; then
  log "job=$job result=skipped reason=AGENT_OPS_SCHEDULE=$flag"
  exit 0
fi

# These jobs stay quiet until they are set up; --force does not change that
case "$job" in
  news-*) needed=(NEWS_AGENT_PASSWORD) ;;
  docs-*) needed=(DOCS_AGENT_PASSWORD DOCS_BOT_TOKEN DOCS_APPROVER_CHAT_ID DOCS_INBOX) ;;
  hive-*) needed=(HIVE_WRITER_PASSWORD HIVE_SOURCE_PASSWORD) ;;
  *) needed=() ;;
esac
for key in "${needed[@]}"; do
  if [[ -z "$(env_value "$key")" ]]; then
    log "job=$job result=skipped reason=not-configured"
    exit 0
  fi
done

# Wait for a running job (e.g. Monday: weekly digest right after the daily run), then give up
exec 9>"$LOCK_FILE"
if ! flock -w "${AGENT_OPS_LOCK_WAIT:-1800}" 9; then
  log "job=$job result=skipped reason=another-job-running wait=${AGENT_OPS_LOCK_WAIT:-1800}s"
  exit 0
fi

cd "$REPO_DIR"
log "job=$job result=started flag=$flag${force:+ $force}"
start=$(date +%s)
set +e
"$DOCKER" compose run --rm -T "${cmd[@]}"
rc=$?
set -e
secs=$(( $(date +%s) - start ))
log "job=$job result=$([[ $rc -eq 0 ]] && echo ok || echo failed) exit=$rc seconds=$secs"
[[ $rc -eq 0 ]] || notify_failure "$rc" "$secs"
exit "$rc"
