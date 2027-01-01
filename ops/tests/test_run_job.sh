#!/usr/bin/env bash
# Offline tests for ops/run-job.sh and ops/schedule.sh (fake docker, temp .env).
#   bash ops/tests/test_run_job.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPS="$HERE/.."
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
export AGENT_OPS_ENV_FILE="$T/.env" AGENT_OPS_LOCK_FILE="$T/lock" DOCKER="$T/docker" CURL="$T/curl"
export AGENT_OPS_JOB_LOG="$T/jobs.log"
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
echo "$*" >> "$(dirname "$0")/calls"; exit "${FAKE_RC:-0}"
FAKE
cat > "$CURL" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; echo "$*" > "$d/curl_argv"; cat > "$d/curl_stdin"; printf 200
FAKE
chmod +x "$DOCKER" "$CURL"
DAILY="compose run --rm -T -e TRIAGE_NOTIFY=p1 -e TRIAGE_PRINT_DIGEST=false -e TRIAGE_DEFERRED_CAP=40 cve-triage"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; fi; }
calls() { cat "$T/calls" 2>/dev/null; }

: > "$T/.env"
out="$("$OPS/run-job.sh" cve-triage-daily)"; rc=$?
check "flag missing -> skipped, exit 0" '[[ $rc -eq 0 && "$out" == *"result=skipped reason=AGENT_OPS_SCHEDULE=off"* && -z "$(calls)" ]]'

echo 'AGENT_OPS_SCHEDULE=off' > "$T/.env"
out="$("$OPS/run-job.sh" cve-triage-daily)"; rc=$?
check "flag off -> skipped, docker not called" '[[ $rc -eq 0 && "$out" == *skipped* && -z "$(calls)" ]]'

out="$("$OPS/run-job.sh" cve-triage-daily --force)"; rc=$?
check "--force runs while off" '[[ $rc -eq 0 && "$(calls)" == "$DAILY" ]]'
rm -f "$T/calls"

"$OPS/schedule.sh" on >/dev/null
check "schedule.sh on flips the flag" 'grep -qx "AGENT_OPS_SCHEDULE=on" "$T/.env" && [[ $(grep -c AGENT_OPS_SCHEDULE "$T/.env") -eq 1 ]]'
out="$("$OPS/run-job.sh" cve-triage-daily)"; rc=$?
check "flag on -> runs, result=ok" '[[ $rc -eq 0 && "$out" == *"result=ok exit=0"* && "$(calls)" == "$DAILY" ]]'
rm -f "$T/calls"

echo 'AGENT_OPS_SCHEDULE="ON" ' > "$T/.env"
"$OPS/run-job.sh" cve-triage-daily >/dev/null
check "quoted/uppercase ON accepted" '[[ -n "$(calls)" ]]'
rm -f "$T/calls"

out="$(FAKE_RC=3 "$OPS/run-job.sh" cve-triage-daily)"; rc=$?
check "docker failure propagates" '[[ $rc -eq 3 && "$out" == *"result=failed exit=3"* ]]'
check "failure without telegram config -> alert skipped" '[[ "$out" == *"alert=skipped reason=no-telegram-config"* && ! -e "$T/curl_argv" ]]'

printf 'AGENT_OPS_SCHEDULE=on\nTELEGRAM_BOT_TOKEN=123:SECRETTOKEN\nTELEGRAM_CHAT_ID=4242\n' > "$T/.env"
out="$(FAKE_RC=1 "$OPS/run-job.sh" cve-triage-daily)"; rc=$?
check "failure -> telegram alert sent" '[[ $rc -eq 1 && "$out" == *"alert=sent http=200"* ]]'
check "alert: token only via stdin config, never argv" 'grep -q "bot123:SECRETTOKEN/sendMessage" "$T/curl_stdin" && ! grep -q SECRETTOKEN "$T/curl_argv" && grep -q "chat_id=4242" "$T/curl_argv"'
rm -f "$T/curl_argv" "$T/curl_stdin"
out="$("$OPS/run-job.sh" cve-triage-daily)"
check "success -> no alert" '[[ ! -e "$T/curl_argv" ]]'
rm -f "$T/calls"

echo 'AGENT_OPS_SCHEDULE=on' > "$T/.env"
"$OPS/run-job.sh" cve-digest-weekly >/dev/null
check "weekly job runs the weekly module with delivery on" '[[ "$(calls)" == "compose run --rm -T -e TRIAGE_NOTIFY=always -e TRIAGE_PRINT_DIGEST=false cve-triage python -m cve_triage.weekly" ]]'
rm -f "$T/calls"

printf 'AGENT_OPS_SCHEDULE=on\nAGENT_OPS_DEFERRED_CAP=0\n' > "$T/.env"
"$OPS/run-job.sh" cve-triage-daily >/dev/null
check "AGENT_OPS_DEFERRED_CAP=0 turns the backlog pass off" '[[ "$(calls)" == *"TRIAGE_DEFERRED_CAP=0 cve-triage" ]]'
rm -f "$T/calls"
printf 'AGENT_OPS_SCHEDULE=on\nAGENT_OPS_DEFERRED_CAP=40; rm -rf /\n' > "$T/.env"
"$OPS/run-job.sh" cve-triage-daily >/dev/null
check "non-numeric cap falls back to 40" '[[ "$(calls)" == *"TRIAGE_DEFERRED_CAP=40 cve-triage" ]]'
rm -f "$T/calls"

out="$("$OPS/run-job.sh" 'rm -rf /' 2>&1)"; rc=$?
check "unknown job refused, exit 2" '[[ $rc -eq 2 && "$out" == *refused* ]]'
rm -f "$T/calls"

exec 8>"$T/lock"; flock -n 8
out="$(AGENT_OPS_LOCK_WAIT=1 "$OPS/run-job.sh" cve-triage-daily)"; rc=$?
check "lock held past the wait -> skipped, docker not called" '[[ $rc -eq 0 && "$out" == *another-job-running* && -z "$(calls)" ]]'
exec 8>&-
flock "$T/lock" sleep 2 & holder=$!; sleep 0.3
t0=$(date +%s); out="$(AGENT_OPS_LOCK_WAIT=10 "$OPS/run-job.sh" cve-triage-daily)"; waited=$(( $(date +%s) - t0 ))
wait $holder
check "lock released within the wait -> job waits, then runs" '[[ "$out" == *"result=ok"* && $waited -ge 1 ]]'
rm -f "$T/calls"

"$OPS/schedule.sh" off >/dev/null
check "schedule.sh off" 'grep -qx "AGENT_OPS_SCHEDULE=off" "$T/.env"'
printf 'FOO=1\n' > "$T/.env"; "$OPS/schedule.sh" off >/dev/null
check "schedule.sh appends when missing, keeps other keys" 'grep -qx "FOO=1" "$T/.env" && grep -qx "AGENT_OPS_SCHEDULE=off" "$T/.env"'

# News digest (PROJ-14): two jobs, skipped until NEWS_AGENT_PASSWORD is set
rm -f "$T/calls"
printf 'AGENT_OPS_SCHEDULE=on\nNEWS_AGENT_PASSWORD=\n' > "$T/.env"
for j in news-collect-daily news-digest-weekly; do
  out="$("$OPS/run-job.sh" "$j")"; rc=$?
  check "$j without a password -> skipped, exit 0" '[[ $rc -eq 0 && "$out" == *"job=$j result=skipped reason=not-configured" && -z "$(calls)" ]]'
  out="$("$OPS/run-job.sh" "$j" --force)"; rc=$?
  check "$j: --force does not override the missing password" '[[ $rc -eq 0 && "$out" == *"reason=not-configured" && -z "$(calls)" ]]'
done
printf 'AGENT_OPS_SCHEDULE=off\n' > "$T/.env"
out="$("$OPS/run-job.sh" news-collect-daily)"
check "kill switch comes before the missing password" '[[ "$out" == *"reason=AGENT_OPS_SCHEDULE=off" ]]'
printf 'AGENT_OPS_SCHEDULE=on\nNEWS_AGENT_PASSWORD=S3CRET\nTELEGRAM_BOT_TOKEN=1:T\nTELEGRAM_CHAT_ID=42\n' > "$T/.env"
out="$("$OPS/run-job.sh" news-collect-daily)"; rc=$?
check "news-collect-daily runs the collect module" '[[ $rc -eq 0 && "$out" == *"result=ok"* && "$(calls)" == "compose run --rm -T news-digest python -m news_digest.collect" ]]'
rm -f "$T/calls" "$T/curl_argv"
out="$(FAKE_RC=3 "$OPS/run-job.sh" news-digest-weekly)"; rc=$?
check "news-digest-weekly runs the weekly module, a failure alerts" '[[ $rc -eq 3 && "$(calls)" == "compose run --rm -T news-digest python -m news_digest.weekly" && "$out" == *"alert=sent http=200"* && "$out" != *S3CRET* ]]'
rm -f "$T/calls"
echo 'NEWS_AGENT_PASSWORD=x' > "$T/.env"
out="$("$OPS/run-job.sh" news-digest-weekly)"
check "kill switch stops a configured news job" '[[ "$out" == *"reason=AGENT_OPS_SCHEDULE=off" && -z "$(calls)" ]]'

# Document triage (PROJ-15): skipped until all four settings are there
rm -f "${T:?}/calls" "${T:?}/curl_argv"
DOCS='AGENT_OPS_SCHEDULE=on\nDOCS_AGENT_PASSWORD=S3CRET\nDOCS_BOT_TOKEN=2:S3CRET\nDOCS_APPROVER_CHAT_ID=42\nDOCS_INBOX=/srv/inbox\nTELEGRAM_BOT_TOKEN=1:T\nTELEGRAM_CHAT_ID=42\n'
for key in DOCS_AGENT_PASSWORD DOCS_BOT_TOKEN DOCS_APPROVER_CHAT_ID DOCS_INBOX; do
  { printf "$DOCS"; echo "$key="; } > "$T/.env"
  for force in "" --force; do
    out="$("$OPS/run-job.sh" docs-triage-daily $force)"; rc=$?
    check "docs-triage-daily $force without $key -> skipped, exit 0" '[[ $rc -eq 0 && "$out" == *"job=docs-triage-daily result=skipped reason=not-configured" && -z "$(calls)" ]]'
  done
done
{ printf "$DOCS"; echo 'AGENT_OPS_SCHEDULE=off'; } > "$T/.env"
out="$("$OPS/run-job.sh" docs-triage-daily)"
check "kill switch stops a configured docs job" '[[ "$out" == *"reason=AGENT_OPS_SCHEDULE=off" && -z "$(calls)" ]]'
printf 'AGENT_OPS_SCHEDULE=off\n' > "$T/.env"
out="$("$OPS/run-job.sh" docs-triage-daily)"
check "kill switch comes before the missing docs settings" '[[ "$out" == *"reason=AGENT_OPS_SCHEDULE=off" ]]'
printf "$DOCS" > "$T/.env"
out="$("$OPS/run-job.sh" docs-triage-daily)"; rc=$?
check "docs-triage-daily runs the triage module" '[[ $rc -eq 0 && "$out" == *"result=ok"* && "$(calls)" == "compose run --rm -T doc-triage python -m doc_triage.run" ]]'
out="$(FAKE_RC=3 "$OPS/run-job.sh" docs-triage-daily)"; rc=$?
check "an unsent proposal alerts, without a secret in the output" '[[ $rc -eq 3 && "$out" == *"alert=sent http=200"* && "$out" != *S3CRET* ]]'
check "the docs timer runs on weekdays at 07:15" 'grep -qxF "OnCalendar=Mon..Fri *-*-* 07:15:00 Europe/Berlin" "$OPS/systemd/agent-ops-docs-triage-daily.timer"'

# Shared memory (PROJ-16): skipped until both passwords are there
rm -f "${T:?}/calls" "${T:?}/curl_argv"
HIVE='AGENT_OPS_SCHEDULE=on\nHIVE_WRITER_PASSWORD=S3CRET\nHIVE_SOURCE_PASSWORD=S3CRET\nTELEGRAM_BOT_TOKEN=1:T\nTELEGRAM_CHAT_ID=42\n'
for key in HIVE_WRITER_PASSWORD HIVE_SOURCE_PASSWORD; do
  { printf "$HIVE"; echo "$key="; } > "$T/.env"
  for force in "" --force; do
    out="$("$OPS/run-job.sh" hive-sync-daily $force)"; rc=$?
    check "hive-sync-daily $force without $key -> skipped, exit 0" '[[ $rc -eq 0 && "$out" == *"job=hive-sync-daily result=skipped reason=not-configured" && -z "$(calls)" ]]'
  done
done
printf 'AGENT_OPS_SCHEDULE=off\n' > "$T/.env"
out="$("$OPS/run-job.sh" hive-sync-daily)"
check "kill switch comes before the missing hive settings" '[[ "$out" == *"reason=AGENT_OPS_SCHEDULE=off" ]]'
{ printf "$HIVE"; echo 'AGENT_OPS_SCHEDULE=off'; } > "$T/.env"
out="$("$OPS/run-job.sh" hive-sync-daily)"
check "kill switch stops a configured hive job" '[[ "$out" == *"reason=AGENT_OPS_SCHEDULE=off" && -z "$(calls)" ]]'
printf "$HIVE" > "$T/.env"
out="$("$OPS/run-job.sh" hive-sync-daily)"; rc=$?
check "hive-sync-daily runs the sync module" '[[ $rc -eq 0 && "$out" == *"result=ok"* && "$(calls)" == "compose run --rm -T hive python -m hive.sync" ]]'
out="$(FAKE_RC=1 "$OPS/run-job.sh" hive-sync-daily)"; rc=$?
check "a failed sync alerts, without a secret in the output" '[[ $rc -eq 1 && "$out" == *"alert=sent http=200"* && "$out" != *S3CRET* ]]'
check "the hive timer runs every day at 07:05, before the docs timer" 'grep -qxF "OnCalendar=*-*-* 07:05:00 Europe/Berlin" "$OPS/systemd/agent-ops-hive-sync-daily.timer"'

# Job log (PROJ-24): the same lines as on stdout, cut under the lock, and no job depends on it
rm -f "${T:?}/calls" "${T:?}/jobs.log"
echo 'AGENT_OPS_SCHEDULE=on' > "$T/.env"
export AGENT_OPS_JOB_LOG="$T/state/jobs.log"
out="$("$OPS/run-job.sh" cve-triage-daily)"
check "the job log gets every line, its folder is created" '[[ $(wc -l < "$AGENT_OPS_JOB_LOG") -eq 2 && "$(cat "$AGENT_OPS_JOB_LOG")" == "$out" ]]'
numbered() { for i in $(seq "$1"); do echo "2026-01-01T00:00:00Z agent-ops line $i"; done > "$AGENT_OPS_JOB_LOG"; }
numbered 4000
"$OPS/run-job.sh" cve-triage-daily >/dev/null
check "4,000 lines are not cut" '[[ $(wc -l < "$AGENT_OPS_JOB_LOG") -eq 4002 ]]'
numbered 4001
"$OPS/run-job.sh" cve-triage-daily >/dev/null
check "4,001 lines are cut to the newest 2,000" '[[ $(wc -l < "$AGENT_OPS_JOB_LOG") -eq 2002 && "$(head -n 1 "$AGENT_OPS_JOB_LOG")" == *" line 2002" && ! -e "$AGENT_OPS_JOB_LOG.tmp" ]]'
numbered 4001
exec 8>"$T/lock"; flock -n 8
AGENT_OPS_LOCK_WAIT=0 "$OPS/run-job.sh" cve-triage-daily >/dev/null
check "without the lock the log is not cut" '[[ $(wc -l < "$AGENT_OPS_JOB_LOG") -eq 4002 ]]'
exec 8>&-
rm -f "${T:?}/calls"; touch "$T/a-file"
out="$(AGENT_OPS_JOB_LOG="$T/a-file/jobs.log" "$OPS/run-job.sh" cve-triage-daily 2>&1)"; rc=$?
check "a job runs without a job log, and says nothing about it" '[[ $rc -eq 0 && "$(calls)" == "$DAILY" && $(wc -l <<<"$out") -eq 2 && "$out" == *"result=ok"* ]]'
export AGENT_OPS_JOB_LOG="$T/jobs.log"

# Weekly watch (PROJ-24): signals on stdin, from a file that is always deleted
cp "$DOCKER" "$T/plain-docker"
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; echo "$*" >> "$d/calls"
if [[ "$*" == *cve_triage.watch ]]; then
  cat > "$d/stdin"; stat -c %a "$TMPDIR"/* > "$d/mode"; ls "$TMPDIR" | wc -l > "$d/files"
  [[ -z "${FAKE_KILL:-}" ]] || { kill -TERM "$PPID"; sleep 1; }
fi
exit "${FAKE_RC:-0}"
FAKE
WATCH="compose run --rm -T cve-triage python -m cve_triage.watch"
mkdir "$T/tmp"; rm -f "${T:?}/calls" "${T:?}/curl_argv"
printf 'AGENT_OPS_SCHEDULE=on\nTELEGRAM_BOT_TOKEN=1:T\nTELEGRAM_CHAT_ID=42\n' > "$T/.env"
out="$(TMPDIR="$T/tmp" "$OPS/run-job.sh" watch-weekly)"; rc=$?
check "watch-weekly runs the watch module" '[[ $rc -eq 0 && "$out" == *"job=watch-weekly result=ok"* && "$(calls)" == "$WATCH" ]]'
check "the signals arrive on stdin, end is last" 'grep -q "^joblog-start " "$T/stdin" && [[ "$(tail -n 1 "$T/stdin")" == end ]]'
check "one signal file, readable by its user only, deleted after a success" '[[ "$(cat "$T/files") $(cat "$T/mode")" == "1 600" && -z "$(ls "$T/tmp")" ]]'
out="$(FAKE_RC=1 TMPDIR="$T/tmp" "$OPS/run-job.sh" watch-weekly)"; rc=$?
check "a failed watch alerts, the file is deleted" '[[ $rc -eq 1 && "$out" == *"alert=sent http=200"* && -z "$(ls "$T/tmp")" ]]'
FAKE_KILL=1 TMPDIR="$T/tmp" "$OPS/run-job.sh" watch-weekly >/dev/null 2>&1; rc=$?
check "a killed watch leaves no file" '[[ $rc -ne 0 && -z "$(ls "$T/tmp")" ]]'
rm -f "${T:?}/calls"
out="$(TMPDIR="$T/none" "$OPS/run-job.sh" watch-weekly 2>/dev/null)"; rc=$?
check "no place for the signals -> failed with an alert, not silent" '[[ $rc -eq 1 && "$out" == *"alert=sent"* && -z "$(calls)" ]]'
echo 'AGENT_OPS_SCHEDULE=off' > "$T/.env"
out="$("$OPS/run-job.sh" watch-weekly)"
check "kill switch stops the watch" '[[ "$out" == *"job=watch-weekly result=skipped reason=AGENT_OPS_SCHEDULE=off" && -z "$(calls)" ]]'
check "the watch timer runs on Monday at 08:00" 'grep -qxF "OnCalendar=Mon *-*-* 08:00:00 Europe/Berlin" "$OPS/systemd/agent-ops-watch-weekly.timer"'
cp "$T/plain-docker" "$DOCKER"

for t in "$OPS"/systemd/*.timer; do
  unit="$(sed -n 's/^Unit=agent-ops-job@\(.*\)\.service$/\1/p' "$t")"
  check "$(basename "$t") is installed and names a known job" 'grep -q "^  $(basename "$t")$" "$OPS/install-timers.sh" && grep -qE "^  $unit\)" "$OPS/run-job.sh"'
done

# The CI `shell` job runs only this file, so the other offline shell tests start from here (PROJ-11)
bash "$HERE/test_create_estate_db.sh"; rc=$?
check "ops/tests/test_create_estate_db.sh passes" '[[ $rc -eq 0 ]]'
bash "$HERE/test_create_news_db.sh"; rc=$?
check "ops/tests/test_create_news_db.sh passes" '[[ $rc -eq 0 ]]'
bash "$HERE/test_create_docs_db.sh"; rc=$?
check "ops/tests/test_create_docs_db.sh passes" '[[ $rc -eq 0 ]]'
bash "$HERE/test_create_hive_db.sh"; rc=$?
check "ops/tests/test_create_hive_db.sh passes" '[[ $rc -eq 0 ]]'
bash "$HERE/test_doc_approver.sh"; rc=$?
check "ops/tests/test_doc_approver.sh passes" '[[ $rc -eq 0 ]]'
bash "$HERE/test_hive_mcp.sh"; rc=$?
check "ops/tests/test_hive_mcp.sh passes" '[[ $rc -eq 0 ]]'
bash "$HERE/test_watch_signals.sh"; rc=$?
check "ops/tests/test_watch_signals.sh passes" '[[ $rc -eq 0 ]]'
bash "$HERE/test_backup.sh"; rc=$?
check "ops/tests/test_backup.sh passes" '[[ $rc -eq 0 ]]'
bash "$HERE/test_ledger_check.sh"; rc=$?
check "ops/tests/test_ledger_check.sh passes" '[[ $rc -eq 0 ]]'
bash "$HERE/test_evidence_pack.sh"; rc=$?
check "ops/tests/test_evidence_pack.sh passes" '[[ $rc -eq 0 ]]'
bash "$HERE/test_fetch_backups.sh"; rc=$?
check "ops/tests/test_fetch_backups.sh passes" '[[ $rc -eq 0 ]]'
bash "$HERE/test_restore_test.sh"; rc=$?
check "ops/tests/test_restore_test.sh passes" '[[ $rc -eq 0 ]]'

echo "passed $pass, failed $fail"
[[ $fail -eq 0 ]]
