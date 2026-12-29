#!/usr/bin/env bash
# Offline tests for ops/fetch-backups.sh (stand-ins for ssh and osascript, the "server" is a temp folder). Called by
# test_run_job.sh in CI, and alone on macOS, where it must run with the system's own Bash 3.2 and BSD tools:
#   /bin/bash ops/tests/test_fetch_backups.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "${T:?}"' EXIT
# A copy without the rest of the repo, as on the second computer
cp "$HERE/../fetch-backups.sh" "$T/fetch-backups.sh"
REPO="$T/server repo"; SERVER="$T/server-backups"; HERE_DIR="$T/copies of mine"
mkdir -p "$REPO/ops" "$T/tmp"
export TMPDIR="$T/tmp" SSH="$T/ssh" OSASCRIPT="$T/osascript"
printf '#!/bin/sh\n[ "$1" = --dir ] && echo "%s"\n' "$SERVER" > "$REPO/ops/backup.sh"
# FAKE_SSH_ERROR: ssh itself fails with this text. FAKE_BREAK: the transfer of a backup ends in the middle
cat > "$SSH" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; echo "$*" >> "$d/calls"
if [ -n "${FAKE_SSH_ERROR:-}" ]; then printf '%s\r\n' "$FAKE_SSH_ERROR" >&2; exit 255; fi
for last; do :; done
case "$last" in
  "cat "*.tar.age\') if [ -n "${FAKE_BREAK:-}" ]; then sh -c "$last" | head -c 5; echo "Timeout, server not responding." >&2; exit 255; fi ;;
esac
exec sh -c "$last"
FAKE
printf '#!/usr/bin/env bash\necho "$*" >> "%s/notes"\n' "$T" > "$OSASCRIPT"
chmod +x "$SSH" "$OSASCRIPT" "$REPO/ops/backup.sh"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; echo "  rc=${rc:-} out=${out:-}"; fi; }
fetch() { out="$("$BASH" "$T/fetch-backups.sh" me@server "$REPO" "$HERE_DIR" 2>&1)"; rc=$?; }
status() { out="$("$BASH" "$T/fetch-backups.sh" --status "$HERE_DIR" 2>&1)"; rc=$?; }
sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi | cut -c1-64; }
day() { printf 'agent-ops-202601%02dT044500Z.tar.age' "$1"; }
put() { echo "content of $1" > "$SERVER/$1"; printf '%s  %s\n' "$(sum < "$SERVER/$1")" "$1" > "$SERVER/$1.sha256"; }
reset() { rm -rf "${SERVER:?}" "${HERE_DIR:?}" "${T:?}/calls" "${T:?}/notes" "${REPO:?}/.state"; mkdir -p "$SERVER"; }
copies() { ls "$HERE_DIR" 2>/dev/null | grep -c 'tar\.age$'; }
same() { cmp -s "$SERVER/$1" "$HERE_DIR/$1" && cmp -s "$SERVER/$1.sha256" "$HERE_DIR/$1.sha256"; }
one_line() { [[ -n "$out" && "$out" != *$'\n'* ]]; }
clean() { [[ -z "$(ls -A "$T/tmp")" && ! -e "$HERE_DIR/.fetch-lock" ]]; }
marked() { [[ -f "$REPO/.state/backup-fetched" ]]; }

# ---------------------------------------------------------------- fetching
reset; for d in 1 2 3; do put "$(day $d)"; done
fetch
check "several missed days in one run" '[[ $rc -eq 0 && "$out" == "3 backups fetched" && $(copies) -eq 3 ]] && same "$(day 1)" && same "$(day 2)" && same "$(day 3)"'
check "one notification" '[[ $(grep -c . "$T/notes") -eq 1 ]] && grep -q "\"3 backups fetched\"" "$T/notes"'
check "the server is told, and nothing else changes there" 'marked && [[ "$(ls -A "$REPO" | tr "\n" " ")" == ".state ops " && $(ls "$SERVER" | wc -l) -eq 6 ]]'
check "no .partial, lock or temporary file stays" 'clean && [[ -z "$(ls "$HERE_DIR" | grep partial)" ]]'
check "never asks, gives up after 5 seconds" 'grep -q "BatchMode=yes.*ConnectTimeout=5.*ServerAliveInterval=.*ServerAliveCountMax=" "$T/calls" && ! grep -v "BatchMode=yes" "$T/calls"'
rm -rf "${REPO:?}/.state" "${T:?}/notes"; fetch
check "nothing new -> silent, no notification, the server is told" '[[ $rc -eq 0 && -z "$out" && ! -e "$T/notes" ]] && marked'
put "$(day 4)"; rm "$SERVER/$(day 4).sha256"; fetch
check "a backup without its checksum file is not fetched yet" '[[ $rc -eq 0 && -z "$out" && $(copies) -eq 3 ]]'
echo half > "$SERVER/$(day 5).partial"; fetch
check "a .partial on the server is not fetched" '[[ $rc -eq 0 && $(copies) -eq 3 ]]'

# ---------------------------------------------------------------- transfers that go wrong
reset; put "$(day 1)"; put "$(day 2)"; echo damaged >> "$SERVER/$(day 2)"; fetch
check "a wrong checksum -> one clear line, exit 1, deleted here" '[[ $rc -eq 1 && "$out" == *"wrong checksum: $(day 2)"* && ! -e "$HERE_DIR/$(day 2)" && ! -e "$HERE_DIR/$(day 2).partial" ]]'
check "the good one is fetched, the server is not told" 'same "$(day 1)" && ! marked && clean'
reset; put "$(day 1)"; echo "no checksum" > "$SERVER/$(day 1).sha256"; fetch
check "an invalid checksum file -> one line, exit 1" '[[ $rc -eq 1 && "$out" == *"not valid"* && $(copies) -eq 0 ]] && one_line && ! marked'
reset; put "$(day 1)"; put "$(day 2)"; cp "$SERVER/$(day 2).sha256" "$SERVER/$(day 1).sha256"; fetch
check "a checksum file of another backup -> exit 1" '[[ $rc -eq 1 && ! -e "$HERE_DIR/$(day 1)" ]]'
reset; put "$(day 1)"; FAKE_BREAK=1 fetch
check "a broken transfer -> one line, exit 1, only a .partial" '[[ $rc -eq 1 && "$out" == *"broke off"* && "$(ls "$HERE_DIR")" == "$(day 1).partial" ]] && one_line && ! marked && clean'
fetch
check "the next run starts the file again" '[[ $rc -eq 0 && $(ls "$HERE_DIR" | wc -l) -eq 2 ]] && same "$(day 1)"'

# ---------------------------------------------------------------- names from the server are data
reset; put "$(day 1)"; mkdir -p "$SERVER/-rf"
for n in ' ' '-n.tar.age' "-$(day 2)" "$(day 2) x" "x $(day 2)" 'agent-ops-20260102T044500Z.tar.age;touch x' 'agent-ops-$(touch x).tar.age' \
  'agent-ops-20269902T044500Z.tar.age' '..' "it's.tar.age" "$(day 3)"$'\n''x'; do
  { echo bad > "$SERVER/$n"; echo bad > "$SERVER/$n.sha256"; } 2>/dev/null
done
# What a server under foreign control can print, whatever its file system allows
printf '#!/bin/sh\necho "%s"\n' "$SERVER" > "$REPO/ops/backup.sh"
mv "$SSH" "$T/plain-ssh"
cat > "$SSH" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"
for last; do :; done
case "$last" in *"ls -1"*) printf '%s\n' "../agent-ops-20260105T044500Z.tar.age" "../agent-ops-20260105T044500Z.tar.age.sha256" "../x" "/etc/passwd" "-rf" ;; esac
exec "$d/plain-ssh" "$@"
FAKE
chmod +x "$SSH"; fetch
check "hostile names are ignored, the good one is fetched" '[[ $rc -eq 0 && "$out" == "1 backups fetched" && "$(ls -A "$HERE_DIR" | tr "\n" " ")" == "$(day 1) $(day 1).sha256 " ]]'
check "nothing is written elsewhere" '[[ -z "$(find "$T" -name x -not -path "$SERVER/*")" && ! -e "$T/agent-ops-20260105T044500Z.tar.age" ]]'
mv "$T/plain-ssh" "$SSH"
reset; put "$(day 1)"; put agent-ops-20990101T000000Z.tar.age
mkdir -p "$HERE_DIR"; for d in $(seq 10 25); do echo mine > "$HERE_DIR/$(day "$d")"; done; fetch
check "a name from the future -> one line, exit 1, nothing deleted" '[[ $rc -eq 1 && "$out" == *"in the future"* && $(copies) -eq 16 && ! -e "$HERE_DIR/agent-ops-20990101T000000Z.tar.age" ]] && one_line && ! marked'
for answer in 'relative/dir' '' "/a b" "/a'; touch x; '" $'/a\n/b'; do
  reset; printf '#!/bin/sh\ncat <<"E"\n%s\nE\n' "$answer" > "$REPO/ops/backup.sh"; fetch
  check "backup folder \"$answer\" -> refused" '[[ $rc -eq 1 && "$out" == *"absolute backup folder"* && $(grep -c . "$T/calls") -eq 1 ]] && one_line'
done
printf '#!/bin/sh\necho "BACKUP_DIR is wrong" >&2; exit 1\n' > "$REPO/ops/backup.sh"; fetch
check "the server can't name its folder -> one line, exit 1" '[[ $rc -eq 1 && "$out" == *"BACKUP_DIR is wrong" ]] && one_line'
printf '#!/bin/sh\necho "%s"\n' "$SERVER" > "$REPO/ops/backup.sh"

# ---------------------------------------------------------------- keeping 14
reset; for d in $(seq 1 16); do put "$(day "$d")"; done
fetch
check "only the newest 14 are fetched" '[[ $rc -eq 0 && "$out" == "14 backups fetched" && $(copies) -eq 14 && ! -e "$HERE_DIR/$(day 2)" && -e "$HERE_DIR/$(day 3)" ]]'
rm -f "${T:?}/calls"; put "$(day 17)"; echo note > "$HERE_DIR/notes.txt"; echo mine > "$HERE_DIR/my $(day 1)"; fetch
check "15 become 14, with their checksum files, foreign files survive" '[[ "$out" == "1 backups fetched" && $(ls "$HERE_DIR" | grep -c "^agent-ops.*age$") -eq 14 && $(ls "$HERE_DIR" | grep -c "sha256$") -eq 14 && ! -e "$HERE_DIR/$(day 3)" && -e "$HERE_DIR/notes.txt" && -e "$HERE_DIR/my $(day 1)" ]]'
rm -rf "${SERVER:?}"; mkdir "$SERVER"; put "$(day 1)"; rm -rf "${REPO:?}/.state"; fetch
check "a server with older files only: nothing fetched or deleted, the server is told" '[[ $rc -eq 0 && -z "$out" && -e "$HERE_DIR/$(day 4)" && ! -e "$HERE_DIR/$(day 1)" ]] && marked'
for d in $(seq 1 3); do echo mine > "$HERE_DIR/$(day "$d")"; done; rm -rf "${SERVER:?}" "${REPO:?}/.state"; fetch
check "a server without backups: nothing deleted, the server is not told" '[[ $rc -eq 0 && "$out" == *"the server has no backup" && $(ls "$HERE_DIR" | grep -c "^agent-ops.*age$") -eq 17 ]] && ! marked'

# ---------------------------------------------------------------- ssh
reset; put "$(day 1)"
for text in "ssh: Could not resolve hostname server: nodename nor servname provided, or not known" \
  "ssh: connect to host server port 22: Operation timed out" "ssh: connect to host server port 22: Connection timed out" \
  "ssh: connect to host server port 22: No route to host" "ssh: connect to host server port 22: Network is unreachable"; do
  FAKE_SSH_ERROR="$text" fetch
  check "silent: ${text##*: }" '[[ $rc -eq 0 && -z "$out" && ! -e "$T/notes" ]] && clean'
done
while IFS='|' read -r text expected; do
  FAKE_SSH_ERROR="$text" fetch
  check "reported: $text" '[[ $rc -eq 1 && "$out" == *"$expected"* ]] && one_line && clean'
done <<'CASES'
me@server: Permission denied (publickey).|the server refused the login
Host key verification failed.|the host key of the server is unknown or has changed
ssh: connect to host server port 22: Connection refused|Connection refused
Something new|Something new
CASES

# ---------------------------------------------------------------- lock, status, arguments
# Another program with the script's name in its command, as a second run would have it
mkdir -p "$HERE_DIR/.fetch-lock"
printf 'sleep 20; :\n' > "$T/busy fetch-backups.sh"
"$BASH" "$T/busy fetch-backups.sh" 2>/dev/null & busy=$!; disown
echo "$busy" > "$HERE_DIR/.fetch-lock/pid"; rm -f "${T:?}/calls"; fetch
check "a second run at the same time does nothing" '[[ $rc -eq 0 && "$out" == *"another run is still busy" && ! -e "$T/calls" && -d "$HERE_DIR/.fetch-lock" ]]'
pkill -P "$busy"; kill "$busy" 2>/dev/null; while kill -0 "$busy" 2>/dev/null; do sleep 0.1; done
fetch
check "the lock of a run that is gone is removed" '[[ $rc -eq 0 && "$out" == "1 backups fetched" ]] && clean'
mkdir "$HERE_DIR/.fetch-lock"; fetch
check "a lock without a number is new, so it is respected" '[[ $rc -eq 0 && "$out" == *"still busy" ]]'
touch -t 202601010000 "$HERE_DIR/.fetch-lock"; fetch
check "an old lock without a number is removed" '[[ $rc -eq 0 && -z "$out" ]] && clean'

rm -f "${T:?}/calls"; ago="$(date -u -v-51H +%Y%m%dT%H%M%SZ 2>/dev/null || date -u -d '51 hours ago' +%Y%m%dT%H%M%SZ)"
echo x > "$HERE_DIR/agent-ops-$ago.tar.age"; status
check "--status: newest backup and its age, without a connection" '[[ $rc -eq 0 && "$out" == "newest backup: agent-ops-$ago.tar.age, 2 days 3 hours old (2 in $HERE_DIR)" && ! -e "$T/calls" ]]'
rm -rf "${HERE_DIR:?}"; status
check "--status without a backup -> one line, exit 1, creates nothing" '[[ $rc -eq 1 && "$out" == *"no backup in"* && ! -e "$HERE_DIR" ]]'
for args in "" "-oProxyCommand=x" "me@server relative" "a /b /c /d"; do
  out="$(HOME="$T" "$BASH" "$T/fetch-backups.sh" $args 2>&1)"; rc=$?
  check "arguments \"$args\" -> refused before ssh" '[[ $rc -eq 1 && ! -e "$T/calls" ]] && one_line'
done
out="$(HOME="$T/home" "$BASH" "$T/fetch-backups.sh" me@server 2>&1)"
check "defaults: /opt/agent-ops and ~/Backups/agent-ops" 'grep -q "/opt/agent-ops/ops/backup.sh. --dir" "$T/calls" && [[ -d "$T/home/Backups/agent-ops" ]]'
if grep -nE 'declare -A|mapfile|readarray|\$\{[a-z]+(,,|\^\^)' "$HERE/../fetch-backups.sh"; then found=1; else found=0; fi
check "nothing that Bash 3.2 does not know" '[[ $found -eq 0 ]]'

echo "fetch-backups: passed $pass, failed $fail (bash $BASH_VERSION)"
[[ $fail -eq 0 ]]
