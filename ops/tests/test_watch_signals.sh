#!/usr/bin/env bash
# Offline tests for ops/watch-signals.sh (fake docker, temp .env and job log). Called by test_run_job.sh in CI.
#   bash ops/tests/test_watch_signals.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/../watch-signals.sh"
T="$(mktemp -d)"; trap 'rm -rf "${T:?}"' EXIT
export AGENT_OPS_ENV_FILE="$T/.env" AGENT_OPS_JOB_LOG="$T/jobs.log" DOCKER="$T/docker"
# Answers with the files `news` and `access.log`; tries to eat stdin, as docker would
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; echo "$*" >> "$d/argv"; cat >> "$d/eaten"
case "$*" in
  "compose run --rm -T news-digest python -m news_digest.status") cat "$d/news" 2>/dev/null; exit "${FAKE_NEWS_RC:-1}" ;;
  "exec squid-1 cat /var/log/squid/access.log") cat "$d/access.log" 2>/dev/null || { echo "No such container: squid-1" >&2; exit 1; } ;;
  *) exit 64 ;;
esac
FAKE
chmod +x "$DOCKER"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; fi; }
ago() { date -u -d "$1 ago" +%Y-%m-%dT%H:%M:%SZ; }
epoch() { date -d "$1 ago" +%s; }
signals() { "$SCRIPT" 2>"$T/err"; }
SHA="commit $(git -C "$HERE" rev-parse HEAD)"

# --- job log
: > "$T/.env"
old="$(ago '9 days')"; new="$(ago '7 days')"
printf '%s agent-ops job=a result=ok\n%s agent-ops job=b result=ok exit=0\n' "$old" "$new" > "$T/jobs.log"
out="$(signals)"; rc=$?
check "commit, start of the log, its last 8 days, end" '[[ $rc -eq 0 && "$out" == "$SHA
joblog-start $old
job $new agent-ops job=b result=ok exit=0
end" ]]'
check "nothing set: docker is not called" '[[ ! -e "$T/argv" ]]'
check "it changes nothing" '[[ "$(ls "$T")" == "docker
err
jobs.log" ]]'
rm "$T/jobs.log"
check "no job log -> unreadable" '[[ "$(signals)" == "$SHA
unreadable joblog
end" ]]'
: > "$T/jobs.log"
check "empty job log -> unreadable" '[[ "$(signals)" == *"unreadable joblog"* ]]'
echo "not a job log" > "$T/jobs.log"
check "a file of another form -> unreadable, nothing of it printed" '[[ "$(signals)" == *"unreadable joblog"* && "$(signals)" != *"not a job"* ]]'
printf '%s agent-ops job=a result=ok\n' "$old" > "$T/jobs.log"

# --- news digest
START="$SHA
joblog-start $old"
echo 'NEWS_AGENT_PASSWORD=S3CRET' > "$T/.env"
printf 'News digest status\n\nRuns, last 7 days\n  collect  failed: Attention: x\n\nAttention:\n  source a-1 failed three times in a row\n  digest 2026-W52 is not delivered\n' > "$T/news"
out="$(signals)"
check "news with points: one line each" '[[ "$out" == "$START
news source a-1 failed three times in a row
news digest 2026-W52 is not delivered
end" ]]'
printf 'Runs, last 7 days\n  none\n\nAttention: nothing\n' > "$T/news"
check "news without a point" '[[ "$(FAKE_NEWS_RC=0 signals)" == "$START
news nothing
end" ]]'
echo "refusing to start: no credentials" > "$T/news"
check "news refused (also exit 1) -> unreadable, its text not printed" '[[ "$(signals)" == "$START
unreadable news
end" ]]'
printf 'Attention:\n' > "$T/news"
check "a cut off list -> unreadable" '[[ "$(signals)" == *"unreadable news"* ]]'
printf 'Attention: nothing\n' > "$T/news"
check "docker itself failed -> unreadable" '[[ "$(FAKE_NEWS_RC=125 signals)" == *"unreadable news"* ]]'
check "nothing reads from stdin of the script" '[[ "$(echo secret | signals)" == *"end" && ! -s "$T/eaten" ]]'

# --- outbound proxy
echo 'AGENT_OPS_WATCH_PROXY=squid-1' > "$T/.env"
rm -f "$T/argv"
t="$(epoch '1 day')"
{
  echo "$(epoch '8 days').001 0 172.18.0.5 TCP_DENIED/403 3900 CONNECT old.example:443 - HIER_NONE/- text/html"
  echo "$t.123      0 172.18.0.5 TCP_DENIED/403 3900 CONNECT Api.example.com:443 - HIER_NONE/- text/html"
  echo "$t.200     90 172.18.0.5 TCP_TUNNEL/200 3900 CONNECT fine.example:443 - HIER_DIRECT/1.2.3.4 -"
  echo "$t.300      0 172.18.0.5 TCP_DENIED/403 3900 GET http://user:pw@web.example:8080/secret?q=1 - HIER_NONE/- text/html"
  echo "$t.400      0 172.18.0.5 TCP_DENIED/400 3900 GET error:invalid-request - HIER_NONE/- text/html"
  echo "$t.500      0 172.18.0.5 TCP_DENIED/403 3900 CONNECT [2001:db8::1]:443 - HIER_NONE/- text/html"
  echo "$t.600      0 172.18.0.5 TCP_DENIED/403 3900 CONNECT <b>x</b>:443 - HIER_NONE/- text/html"
  echo "$t.700      0 172.18.0.5 TCP_DENIED/403"
} > "$T/access.log"
out="$(signals)"
check "proxy: the host only, of denied calls of the last 7 days" '[[ "$out" == "$START
proxy $t Api.example.com
proxy $t web.example
proxy $t invalid
proxy $t invalid
proxy $t invalid
proxy $t invalid
end" ]]'
check "only this one docker command" '[[ "$(cat "$T/argv")" == "exec squid-1 cat /var/log/squid/access.log" ]]'
: > "$T/access.log"
check "proxy without a denied call: no line" '[[ "$(signals)" == "$START
end" ]]'
rm "$T/access.log"
check "proxy not running -> unreadable" '[[ "$(signals)" == "$START
unreadable proxy
end" ]]'
rm -f "$T/argv"; echo 'AGENT_OPS_WATCH_PROXY=--privileged' > "$T/.env"
check "a name that is an option -> unreadable, docker not called" '[[ "$(signals)" == *"unreadable proxy"* && ! -e "$T/argv" ]]'

# --- several at once
printf 'NEWS_AGENT_PASSWORD=x\nAGENT_OPS_WATCH_PROXY=squid-1\n' > "$T/.env"; rm -f "$T/jobs.log" "$T/news"
check "every part fails on its own, end is still last" '[[ "$(signals)" == "$SHA
unreadable joblog
unreadable news
unreadable proxy
end" ]]'
check "the script is executable" '[[ -x "$SCRIPT" ]]'

echo "watch-signals: passed $pass, failed $fail"
[[ $fail -eq 0 ]]
