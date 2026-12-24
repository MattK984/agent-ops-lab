#!/usr/bin/env bash
# Offline tests for ops/doc-approver.sh and the kill switch (fake docker, temp .env). Called by
# test_run_job.sh in CI.
#   bash ops/tests/test_doc_approver.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPS="$HERE/.."
T="$(mktemp -d)"; trap 'rm -rf "${T:?}"' EXIT
export AGENT_OPS_ENV_FILE="$T/.env" DOCKER="$T/docker"
# Remembers the container like the server would, and what the flag was when it was stopped
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"
echo "$*" >> "$d/argv"
[[ -z "${FAKE_BROKEN:-}" ]] || { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
case "$*" in
  *" up -d "*) touch "$d/running" ;;
  "stop "* | "container inspect "*)
    [[ -e "$d/running" ]] || { echo "Error response from daemon: No such container: agent-ops-doc-approver" >&2; exit 1; }
    if [[ "$1" == stop ]]; then
      grep AGENT_OPS_SCHEDULE "$d/.env" > "$d/flag_at_stop"; rm "${d:?}/running"; echo agent-ops-doc-approver
    else
      echo "running since 2027-01-15T07:00:00Z, restarts: 0"
    fi ;;
  "logs "*) echo "doc-triage: approver started" ;;
esac
FAKE
chmod +x "$DOCKER"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; echo "  rc=${rc:-} out=${out:-}"; fi; }
run() { out="$("$OPS/$1" "${@:2}" 2>&1)"; rc=$?; }
forget() { rm -f "${T:?}/argv"; }
reset() {
  forget; rm -f "${T:?}/running" "${T:?}/flag_at_stop"
  printf 'AGENT_OPS_SCHEDULE=on\nDOCS_APPROVER_PASSWORD=S3CRET\nDOCS_BOT_TOKEN=1:S3CRET\nDOCS_APPROVER_ID=7\nDOCS_APPROVER_CHAT_ID=42\n' > "$T/.env"
}

reset; run doc-approver.sh up
check "up starts only the approver, without a build" '[[ $rc -eq 0 && "$(cat "$T/argv")" == "compose --env-file $T/.env --profile approver up -d --no-deps --no-build doc-approver" ]]'
check "no secret in arguments or output" '! grep -q S3CRET "$T/argv" && [[ "$out" != *S3CRET* ]]'
run doc-approver.sh status
check "status of a running approver" '[[ $rc -eq 0 && "$out" == "approver: running since "*"approver started" ]]'
run schedule.sh off
check "schedule.sh off stops the approver" '[[ $rc -eq 0 && ! -e "$T/running" && "$out" == *"AGENT_OPS_SCHEDULE=off"*"approver stopped"* ]] && grep -qx "stop agent-ops-doc-approver" "$T/argv"'
check "the flag is off before the approver is stopped" 'grep -qx "AGENT_OPS_SCHEDULE=off" "$T/flag_at_stop"'
forget; run doc-approver.sh up
check "up refuses while the switch is off" '[[ $rc -eq 1 && "$out" == *"AGENT_OPS_SCHEDULE=off"* && ! -e "$T/argv" ]]'
run schedule.sh on
check "schedule.sh on does not start the approver" '[[ $rc -eq 0 && ! -e "$T/argv" ]]'
run schedule.sh off
check "off without an approver is fine" '[[ $rc -eq 0 && "$out" == *"approver not running"* ]]'
run doc-approver.sh status
check "status without an approver" '[[ $rc -eq 0 && "$out" == "approver: not running" ]]'

reset; touch "$T/running"; FAKE_BROKEN=1 run schedule.sh off
check "failed stop -> the flag stays off, said so, exit 1" '[[ $rc -eq 1 && "$out" == *"could not be stopped"*"may still be running"* ]] && grep -qx "AGENT_OPS_SCHEDULE=off" "$T/.env"'
FAKE_BROKEN=1 run doc-approver.sh status
check "no answer from docker is not \"not running\"" '[[ $rc -eq 1 && "$out" == *"could not be checked"* ]]'
echo 'AGENT_OPS_SCHEDULE=on' > "$T/.env"; touch "$T/running"; run schedule.sh off
check "off works with an incomplete .env" '[[ $rc -eq 0 && ! -e "$T/running" ]]'

reset; sed -i '/^AGENT_OPS_SCHEDULE/d' "$T/.env"; run doc-approver.sh up
check "no switch in .env counts as off" '[[ $rc -eq 1 && ! -e "$T/argv" ]]'
for key in DOCS_APPROVER_PASSWORD DOCS_BOT_TOKEN DOCS_APPROVER_ID DOCS_APPROVER_CHAT_ID; do
  reset; sed -i "s/^$key=.*/$key=/" "$T/.env"; run doc-approver.sh up
  check "up without $key names it" '[[ $rc -eq 1 && "$out" == "refused: not set in .env: $key" && ! -e "$T/argv" ]]'
done
for args in "" "restart" "up now"; do
  # shellcheck disable=SC2086
  run doc-approver.sh $args
  check "usage for '$args'" '[[ $rc -eq 2 && "$out" == usage:* ]]'
done

echo "doc-approver: passed $pass, failed $fail"
[[ $fail -eq 0 ]]
