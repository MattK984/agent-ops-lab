#!/usr/bin/env bash
# Offline tests for ops/hive-mcp.sh and the kill switch with two services (fake docker, temp .env). Called by
# test_run_job.sh in CI.
#   bash ops/tests/test_hive_mcp.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPS="$HERE/.."
T="$(mktemp -d)"; trap 'rm -rf "${T:?}"' EXIT
export AGENT_OPS_ENV_FILE="$T/.env" DOCKER="$T/docker"
# Remembers each container by its name, and what the flag was when it was stopped.
# FAKE_BROKEN=<name>: docker does not answer for this container
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"
echo "$*" >> "$d/argv"
name="${*: -1}"
[[ -z "${FAKE_BROKEN:-}" || "$name" != *"$FAKE_BROKEN" ]] || { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
case "$*" in
  *" up -d "*) touch "$d/running-agent-ops-$name" ;;
  "stop "* | "container inspect "*)
    [[ -e "$d/running-$name" ]] || { echo "Error response from daemon: No such container: $name" >&2; exit 1; }
    if [[ "$1" == stop ]]; then
      grep AGENT_OPS_SCHEDULE "$d/.env" > "$d/flag-$name"; rm "${d:?}/running-$name"; echo "$name"
    else
      echo "running since 2027-01-15T07:00:00Z, restarts: 0"
    fi ;;
  "logs "*) echo "hive: MCP server started for chat" ;;
esac
FAKE
chmod +x "$DOCKER"
MCP="$T/running-agent-ops-hive-mcp"; APPROVER="$T/running-agent-ops-doc-approver"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; echo "  rc=${rc:-} out=${out:-}"; fi; }
run() { out="$("$OPS/$1" "${@:2}" 2>&1)"; rc=$?; }
forget() { rm -f "${T:?}/argv"; }
reset() {
  forget; rm -f "${T:?}"/running-* "${T:?}"/flag-*
  printf 'AGENT_OPS_SCHEDULE=on\nHIVE_MCP_TOKENS=chat:S3CRET\nHIVE_READER_PASSWORD=S3CRET\n' > "$T/.env"
}

reset; run hive-mcp.sh up
check "up starts only the server, without Postgres and without a build" '[[ $rc -eq 0 && "$(cat "$T/argv")" == "compose --env-file $T/.env --profile mcp up -d --no-deps --no-build hive-mcp" ]]'
check "no secret in arguments or output" '! grep -q S3CRET "$T/argv" && [[ "$out" != *S3CRET* ]]'
run hive-mcp.sh status
check "status of a running server" '[[ $rc -eq 0 && "$out" == "MCP server: running since "*"MCP server started for chat" ]]'
run hive-mcp.sh down
check "down stops it" '[[ $rc -eq 0 && "$out" == "MCP server stopped" && ! -e "$MCP" ]]'
run hive-mcp.sh down
check "down without a server is fine" '[[ $rc -eq 0 && "$out" == "MCP server not running" ]]'
run hive-mcp.sh status
check "status without a server" '[[ $rc -eq 0 && "$out" == "MCP server: not running" ]]'

reset; touch "$MCP" "$APPROVER"; run schedule.sh off
check "schedule.sh off stops both services" '[[ $rc -eq 0 && ! -e "$MCP" && ! -e "$APPROVER" && "$out" == *"AGENT_OPS_SCHEDULE=off"*"approver stopped"*"MCP server stopped" ]]'
check "the flag is off before the server is stopped" 'grep -qx "AGENT_OPS_SCHEDULE=off" "$T/flag-agent-ops-hive-mcp"'
forget; run hive-mcp.sh up
check "up refuses while the switch is off" '[[ $rc -eq 1 && "$out" == *"AGENT_OPS_SCHEDULE=off"* && ! -e "$T/argv" ]]'
run schedule.sh on
check "schedule.sh on does not start the server" '[[ $rc -eq 0 && ! -e "$T/argv" ]]'
run schedule.sh off
check "off without any service is fine" '[[ $rc -eq 0 && "$out" == *"approver not running"*"MCP server not running" ]]'

reset; touch "$MCP" "$APPROVER"; FAKE_BROKEN=doc-approver run schedule.sh off
check "approver can't be stopped -> the server is stopped, exit 1" '[[ $rc -eq 1 && -e "$APPROVER" && ! -e "$MCP" && "$out" == *"the approver may still be running"*"MCP server stopped" ]]'
reset; touch "$MCP" "$APPROVER"; FAKE_BROKEN=hive-mcp run schedule.sh off
check "server can't be stopped -> the approver is stopped, said so, exit 1" '[[ $rc -eq 1 && -e "$MCP" && ! -e "$APPROVER" && "$out" == *"approver stopped"*"the MCP server may still be running"*"docker stop agent-ops-hive-mcp" ]]'
check "the flag stays off after a failed stop" 'grep -qx "AGENT_OPS_SCHEDULE=off" "$T/.env"'
FAKE_BROKEN=hive-mcp run hive-mcp.sh status
check "no answer from docker is not \"not running\"" '[[ $rc -eq 1 && "$out" == *"could not be checked"* ]]'
echo 'AGENT_OPS_SCHEDULE=on' > "$T/.env"; touch "$MCP"; run schedule.sh off
check "off works with an incomplete .env" '[[ $rc -eq 0 && ! -e "$MCP" ]]'

reset; sed -i '/^AGENT_OPS_SCHEDULE/d' "$T/.env"; run hive-mcp.sh up
check "no switch in .env counts as off" '[[ $rc -eq 1 && ! -e "$T/argv" ]]'
for key in HIVE_MCP_TOKENS HIVE_READER_PASSWORD; do
  reset; sed -i "s/^$key=.*/$key=/" "$T/.env"; run hive-mcp.sh up
  check "up without $key names it" '[[ $rc -eq 1 && "$out" == "refused: not set in .env: $key" && ! -e "$T/argv" ]]'
done
for args in "" "restart" "up now"; do
  # shellcheck disable=SC2086
  run hive-mcp.sh $args
  check "usage for '$args'" '[[ $rc -eq 2 && "$out" == usage:* ]]'
done

echo "hive-mcp: passed $pass, failed $fail"
[[ $fail -eq 0 ]]
