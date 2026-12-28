#!/usr/bin/env bash
# What this host knows about the past week, one signal per line on stdout (PROJ-24, docs/watch.md). Changes nothing.
#   ops/watch-signals.sh | docker compose run --rm -T cve-triage python -m cve_triage.watch --dry-run
#
#   commit <sha>                    HEAD of this repo
#   joblog-start <time>             time of the first line in the job log
#   job <line>                      the job log of the last 8 days (ops/run-job.sh writes it)
#   news <text>                     a point under `Attention` of news_digest.status, or `news nothing`
#   proxy <epoch> <host>            a call the outbound proxy denied in the last 7 days: the host only
#   unreadable <joblog|news|proxy>  this part could not be read
#   end                             always last; without it the watch refuses, because the input was cut off
#
# No `set -e`: a part that fails gives one `unreadable` line, and the script goes on. A part is read completely
# before anything of it is printed.
set -uo pipefail
exec </dev/null # nothing here may wait for input

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${AGENT_OPS_ENV_FILE:-$REPO_DIR/.env}"
JOB_LOG="${AGENT_OPS_JOB_LOG:-$REPO_DIR/.state/jobs.log}"
DOCKER="${DOCKER:-docker}"

# Read one key from .env without sourcing it (strips quotes and whitespace; as in run-job.sh)
env_value() {
  local line
  [[ -r "$ENV_FILE" ]] || return 0
  line="$(grep -E "^[[:space:]]*$1=" "$ENV_FILE" | tail -n 1 || true)"
  line="${line#*=}"
  printf '%s' "${line//[[:space:]\"\']/}"
}

# Prints a part, or nothing at all if it is empty
part() { [[ -z "$1" ]] || printf '%s\n' "$1"; }

job_log() {
  local since
  since="$(date -u -d '8 days ago' +%Y-%m-%dT%H:%M:%SZ)" || return 1
  # Times in this form sort like text. The first line must have one, otherwise this is not the job log.
  LC_ALL=C awk -v since="$since" '
    NR == 1 {
      if ($1 !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z$/) exit 1
      print "joblog-start " $1
      found = 1
    }
    $1 >= since { print "job " $0 }
    END { if (!found) exit 1 }' "$JOB_LOG" 2>/dev/null
}

news_status() {
  local out rc
  out="$("$DOCKER" compose run --rm -T news-digest python -m news_digest.status 2>/dev/null)"
  rc=$?
  # 0: nothing · 1: a point or a refusal, told apart by the Attention line · anything else: it did not run
  [[ $rc -le 1 ]] || return 1
  awk '
    $0 == "Attention: nothing" { print "news nothing"; found = 1; exit }
    points && /^  [^ ]/ { print "news " substr($0, 3); found = 1 }
    $0 == "Attention:" { points = 1 }
    END { if (!found) exit 1 }' <<<"$out"
}

# Squid native format: field 1 time, field 4 result, field 7 target (host:port or a URL)
blocked_calls() {
  local since
  [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || return 1
  since="$(TZ=Europe/Berlin date -d '7 days ago' +%s)" || return 1
  "$DOCKER" exec "$1" cat /var/log/squid/access.log 2>/dev/null | LC_ALL=C awk -v since="$since" '
    $1 ~ /^[0-9]+(\.[0-9]+)?$/ && $1 + 0 >= since + 0 && $4 ~ /^TCP_DENIED/ {
      split($1, time, ".")
      host = $7
      sub(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//, "", host)
      sub(/[\/?#].*$/, "", host)
      sub(/^.*@/, "", host)
      sub(/:[0-9]*$/, "", host)
      if (host !~ /^[A-Za-z0-9.-]+$/ || length(host) > 253) host = "invalid"
      print "proxy " time[1] " " host
    }'
}

cd "$REPO_DIR" || exit 1

if sha="$(git rev-parse HEAD 2>/dev/null)"; then echo "commit $sha"; fi

if lines="$(job_log)"; then part "$lines"; else echo "unreadable joblog"; fi

if [[ -n "$(env_value NEWS_AGENT_PASSWORD)" ]]; then
  if lines="$(news_status)"; then part "$lines"; else echo "unreadable news"; fi
fi

proxy="$(env_value AGENT_OPS_WATCH_PROXY)"
if [[ -n "$proxy" ]]; then
  if lines="$(blocked_calls "$proxy")"; then part "$lines"; else echo "unreadable proxy"; fi
fi

echo "end"
