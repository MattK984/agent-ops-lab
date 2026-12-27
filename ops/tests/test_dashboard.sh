#!/usr/bin/env bash
# Offline tests for ops/dashboard.sh (fake docker and tailscale, temp .env).
#   bash ops/tests/test_dashboard.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/../dashboard.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
export AGENT_OPS_ENV_FILE="$T/.env" DOCKER="$T/docker" TAILSCALE="$T/tailscale" DASHBOARD_WAIT=2
# Remembers the container like the server would: state = running | exited, or no file
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"
echo "$*" >> "$d/argv"
state="$(cat "$d/state" 2>/dev/null)"
case "$*" in
  "container inspect "*)
    [[ -n "$state" ]] || exit 1
    case "$4" in
      *.State.Running*) [[ "$state" == running ]] && echo true || echo false ;;
      *FinishedAt*) echo "abcdef123456@$(cat "$d/finished" 2>/dev/null || echo 2026-12-22T10:00:00Z)" ;;
      *StartedAt*) date -u -d '-10 minutes' +%Y-%m-%dT%H:%M:%S.123456789Z ;;
      *max-seconds*) echo 7200 ;;
      *PortBindings*) cat "$d/bind" ;;
      *) echo abcdef1234567890 ;;
    esac ;;
  "image inspect "*) [[ -e "$d/image" ]] ;;
  "ps -q --filter "*) cat "$d/busy" 2>/dev/null; exit 0 ;;
  *" ps -q --status running postgres") cat "$d/postgres" 2>/dev/null; exit 0 ;;
  *" up -d "*)
    echo "DASHBOARD_BIND=$DASHBOARD_BIND CVE_DB=$CVE_DB CVE_INVENTORY=$CVE_INVENTORY" > "$d/up_env"
    echo "$DASHBOARD_BIND" > "$d/bind"; echo "${FAKE_AFTER_UP:-running}" > "$d/state" ;;
  *" exec -T postgres "*) cat > "$d/sql" ;;
  "exec "*) printf '104857600\n209715200\n' ;;
  "logs "*) cat "$d/logs" 2>/dev/null; exit 0 ;;
  "stop "*) echo exited > "$d/state"; echo "dashboard: stopped reason=stopped exit=0 peak_mib=211" >> "$d/logs" ;;
  "rm "*) rm -f "$d/state" "$d/logs" ;;
esac
FAKE
cat > "$TAILSCALE" <<'FAKE'
#!/usr/bin/env bash
cat "$(dirname "$0")/addresses" 2>/dev/null
FAKE
chmod +x "$DOCKER" "$TAILSCALE"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; echo "  rc=${rc:-} out=${out:-}"; fi; }
run() { out="$("$SCRIPT" "$@" 2>&1)"; rc=$?; }
reset() {
  rm -f "$T"/{argv,all,state,logs,finished,busy,bind,up_env,sql,ram.log}
  echo 100.101.102.103 > "$T/addresses"; echo pg1 > "$T/postgres"; touch "$T/image"
  echo "dashboard: ready, data=postgres" > "$T/logs"
  cat > "$T/.env" <<ENV
POSTGRES_USER=owner
POSTGRES_DB=main_db
CVE_AGENT_USER=cve_agent
CVE_DB=plant_db
CVE_INVENTORY=/app/inventory/plant-estate.yaml
DASHBOARD_DB_USER=dash_reader
DASHBOARD_DB_PASSWORD="S3CRETpw"
DASHBOARD_RAM_LOG=$T/ram.log
ENV
}
started() { grep -q ' up -d ' "$T/argv" 2>/dev/null; }

# --- usage
reset
for args in "" "nope" "up plant" "down now" "build bank" "up bank x"; do
  # shellcheck disable=SC2086
  run $args
  check "usage for '$args'" '[[ $rc -eq 2 && "$out" == usage:* && ! -e "$T/argv" ]]'
done

DOCKER="$T/no-docker" run status
check "no docker -> an error, not 'not running'" '[[ $rc -eq 1 && "$out" == "docker is not installed on this host" ]]'

# --- up
run up
check "up starts and prints address and end" '[[ $rc -eq 0 && "$out" == *"http://100.101.102.103:4010"*"stops by itself at "*"("1[01][09]" min left)"* ]]'
check "up binds to the Tailscale address, on the estate in .env" 'grep -qx "DASHBOARD_BIND=100.101.102.103 CVE_DB=plant_db CVE_INVENTORY=/app/inventory/plant-estate.yaml" "$T/up_env"'
check "up starts only the dashboard and never builds or pulls" 'grep -q -- "--profile dashboard up -d --no-deps --no-build --pull never dashboard$" "$T/argv" && ! grep -q " build" "$T/argv"'
rm "$T/argv"; run up
check "running already -> address, exit 0, no second start" '[[ $rc -eq 0 && "$out" == *"already running"*"http://100.101.102.103:4010"* ]] && ! started'
reset; run up bank
check "up bank: main database and bank inventory" '[[ $rc -eq 0 ]] && grep -qx "DASHBOARD_BIND=100.101.102.103 CVE_DB=main_db CVE_INVENTORY=/app/inventory/bank-estate.yaml" "$T/up_env"'
reset; sed -i '/^CVE_DB=/d;/^CVE_INVENTORY=/d' "$T/.env"; run up
check "no estate in .env -> the same defaults as the agent" 'grep -qx "DASHBOARD_BIND=100.101.102.103 CVE_DB=main_db CVE_INVENTORY=/app/inventory/bank-estate.yaml" "$T/up_env"'

for address in "" 203.0.113.7 0.0.0.0 127.0.0.1 100.63.255.255 100.128.0.1 100.100.1.256 192.168.1.5 $'100.101.102.103\n100.101.102.104' "100.101.102.103 x"; do
  reset; printf '%s\n' "$address" > "$T/addresses"; run up
  check "up refuses with address '${address//$'\n'/,}'" '[[ $rc -eq 1 && "$out" == *"no single Tailscale address"* ]] && ! started'
done
reset; rm "$T/addresses"; run up
check "up refuses without tailscale" '[[ $rc -eq 1 ]] && ! started'
for address in 100.64.0.1 100.127.255.254; do
  reset; echo "$address" > "$T/addresses"; run up
  check "$address is in 100.64.0.0/10" '[[ $rc -eq 0 ]] && started'
done

for key in DASHBOARD_DB_USER DASHBOARD_DB_PASSWORD; do
  reset; sed -i "s/^$key=.*/$key=/" "$T/.env"; run up
  check "up refuses without $key" '[[ $rc -eq 1 && "$out" == *"must be set"* ]] && ! started'
done
reset; sed -i 's/^DASHBOARD_DB_PASSWORD=.*/DASHBOARD_DB_PASSWORD=S3CRET$x/' "$T/.env"; run up
check "password Compose would read differently -> refused, not shown" '[[ $rc -eq 1 && "$out" == *"hex password"* && "$out" != *S3CRET* ]] && ! started'
reset; : > "$T/postgres"; run up
check "up refuses without Postgres and does not start it" '[[ $rc -eq 1 && "$out" == *"Postgres is not running"* ]] && ! started'
reset; rm "$T/image"; run up
check "up refuses without the image and does not build it" '[[ $rc -eq 1 && "$out" == *"image is missing"* ]] && ! started && ! grep -q " build" "$T/argv"'
reset; echo "dashboard: refusing to start: the database role must be read-only" > "$T/logs"; FAKE_AFTER_UP=exited run up
check "the app refused its role -> error, no address" '[[ $rc -eq 1 && "$out" == *"must be read-only"* && "$out" != *http* ]]'

# --- busy
for cmd in up build; do
  reset; echo 'DASHBOARD_BUSY_FILTER=label=heavy=1' >> "$T/.env"; echo c1 > "$T/busy"; run $cmd
  check "$cmd refuses with exit 3 while busy" '[[ $rc -eq 3 && "$out" == *"another heavy job is running"* ]] && ! started && ! grep -q " build dashboard" "$T/argv"'
  check "$cmd asks docker with the filter from .env" 'grep -qx "ps -q --filter label=heavy=1" "$T/argv"'
  rm "$T/busy"; run $cmd
  check "$cmd runs when nothing matches" '[[ $rc -eq 0 ]]'
done
reset; echo c1 > "$T/busy"; run build
check "no filter -> no check; build builds the dashboard only" '[[ $rc -eq 0 ]] && ! grep -q -- "--filter" "$T/argv" && grep -q -- "--profile dashboard build dashboard$" "$T/argv"'

# --- status, down and the peak memory
reset; run status
check "status without a container" '[[ $rc -eq 0 && "$out" == "not running" ]]'
run down
check "down without a container" '[[ $rc -eq 0 && "$out" == "not running" && ! -e "$T/ram.log" ]]'
run up; run status
check "status: address, time left, memory now and peak" '[[ $rc -eq 0 && "$out" == running*http*"min left"*"memory: 100 MiB, peak 200 MiB"* ]]'
check "status of a running page logs nothing" '[[ ! -e "$T/ram.log" ]]'
run down
check "down stops it and prints the peak" '[[ $rc -eq 0 && "$out" == "stopped, peak memory 211 MiB" && ! -e "$T/state" ]]'
check "down logs the peak once" '[[ "$(grep -c "peak_mib=211 session=abcdef123456@" "$T/ram.log")" -eq 1 && "$(wc -l < "$T/ram.log")" -eq 1 ]]'

for next in status up down; do
  reset; echo exited > "$T/state"; echo "dashboard: stopped reason=time-limit exit=0 peak_mib=187" > "$T/logs"; run $next
  check "ended by itself: '$next' logs the peak" '[[ $rc -eq 0 || $next == up ]] && [[ "$(grep -c peak_mib=187 "$T/ram.log")" -eq 1 ]]'
  run status; run down; run down
  check "ended by itself: only once after '$next'" '[[ "$(grep -c peak_mib=187 "$T/ram.log")" -eq 1 ]]'
done
reset; echo exited > "$T/state"; : > "$T/logs"; run down
check "no peak line (killed) -> logged as unknown" '[[ $rc -eq 0 ]] && grep -q "peak_mib=unknown" "$T/ram.log"'
reset; sed -i '/^DASHBOARD_RAM_LOG=/d' "$T/.env"; echo exited > "$T/state"; mkdir -p "$T/home"; HOME="$T/home" run down
check "default log is ~/dashboard-ram.log" '[[ -s "$T/home/dashboard-ram.log" ]]'

# --- grant
reset; run grant
check "grant applies the role file to the database in .env" '[[ $rc -eq 0 && "$out" == *"plant_db"* ]] && grep -q -- "--single-transaction .* plant_db$" "$T/argv" && grep -q "GRANT USAGE ON SCHEMA cve" "$T/sql"'
check "role and password reach psql on stdin" 'grep -qx "\\\\set reader_user .dash_reader." "$T/sql" && grep -qx "\\\\set reader_pw .S3CRETpw." "$T/sql"'
run grant bank
check "grant bank uses the main database" '[[ $rc -eq 0 ]] && tail -n 1 "$T/argv" | grep -q " main_db$"'
for name in owner cve_agent cve_risk_owner postgres 'x;drop' Dash; do
  reset; sed -i "s/^DASHBOARD_DB_USER=.*/DASHBOARD_DB_USER=$name/" "$T/.env"; run grant
  check "grant refuses the role '$name'" '[[ $rc -eq 1 && ! -e "$T/sql" ]]'
done

# --- no secret in any argument or output, over one whole session
reset; all=""
for args in grant "grant bank" build up status down; do
  # shellcheck disable=SC2086
  run $args; all+="$out"
done
check "no secret in arguments or output" '! grep -q S3CRET "$T/argv" && [[ "$all" != *S3CRET* ]]'
check "never bound to 0.0.0.0" '! grep -q "0\.0\.0\.0" "$T/argv" "$T/up_env"'

echo "dashboard: passed $pass, failed $fail"
[[ $fail -eq 0 ]]
