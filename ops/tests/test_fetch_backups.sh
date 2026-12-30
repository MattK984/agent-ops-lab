#!/usr/bin/env bash
# Offline tests for ops/fetch-backups.sh (stand-ins for ssh and osascript, the "server" is a temp folder; a real
# ssh-keygen with throwaway keys). Called by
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
# FAKE_SSH_ERROR: ssh itself fails with this text. FAKE_BREAK: the transfer of a backup ends in the middle.
# FAKE_LEDGER: the exit code of the first command for the ledger checkpoints, FAKE_LEDGER_FETCH: of the second one
cat > "$SSH" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; echo "$*" >> "$d/calls"
if [ -n "${FAKE_SSH_ERROR:-}" ]; then printf '%s\r\n' "$FAKE_SSH_ERROR" >&2; exit 255; fi
for last; do :; done
case "$last" in
  "cat "*.tar.age\') if [ -n "${FAKE_BREAK:-}" ]; then sh -c "$last" | head -c 5; echo "Timeout, server not responding." >&2; exit 255; fi ;;
  *ledger-checkpoints*base64*) [ -z "${FAKE_LEDGER_FETCH:-}" ] || { echo "Connection closed." >&2; exit "$FAKE_LEDGER_FETCH"; } ;;
  *ledger-checkpoints*) [ -z "${FAKE_LEDGER:-}" ] || { echo "Connection closed." >&2; exit "$FAKE_LEDGER"; } ;;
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
check "--status: newest backup and its age, without a connection" '[[ $rc -eq 0 && "$out" == "newest backup: agent-ops-$ago.tar.age, 2 days 3 hours old (2 in $HERE_DIR)
ledger checkpoints: not set up, there is no ledger-signers in $HERE_DIR" && ! -e "$T/calls" ]]'
rm -rf "${HERE_DIR:?}"; status
check "--status without a backup -> one line, exit 1, creates nothing" '[[ $rc -eq 1 && "$out" == *"no backup in"* && ! -e "$HERE_DIR" ]]'
for args in "" "-oProxyCommand=x" "me@server relative" "a /b /c /d"; do
  out="$(HOME="$T" "$BASH" "$T/fetch-backups.sh" $args 2>&1)"; rc=$?
  check "arguments \"$args\" -> refused before ssh" '[[ $rc -eq 1 && ! -e "$T/calls" ]] && one_line'
done
out="$(HOME="$T/home" "$BASH" "$T/fetch-backups.sh" me@server 2>&1)"
check "defaults: /opt/agent-ops and ~/Backups/agent-ops" 'grep -q "/opt/agent-ops/ops/backup.sh. --dir" "$T/calls" && [[ -d "$T/home/Backups/agent-ops" ]]'
# ---------------------------------------------------------------- signed ledger checkpoints (PROJ-29)
THERE="$REPO/.state/ledger-checkpoints"; COPY="$HERE_DIR/ledger-checkpoints"
for k in key other; do
  ssh-keygen -q -t ed25519 -N '' -C '' -f "$T/$k"
  echo "agent-ops-ledger namespaces=\"agent-ops-ledger\" $(cat "$T/$k.pub")" > "$T/$k.signers"
done
rec() { printf 'record-%012d.txt' "$1"; }
sign() { rm -f "$1.sig"; ssh-keygen -Y sign -q -f "$T/$2" -n agent-ops-ledger "$1" </dev/null 2>/dev/null; }
text() { printf 'agent-ops ledger checkpoint v1\ndatabase %s\nrecord %s\nhash %s\nsigned 2027-01-12T04:30:07Z\n' "$1" "$2" "$(echo "${3:-$1 $2}" | sum)"; }
point() { # $1 = database, $2 = number, $3 = another content, $4 = key
  mkdir -p "$THERE/$1"; text "$1" "$2" "${3:-}" > "$THERE/$1/$(rec "$2")"; sign "$THERE/$1/$(rec "$2")" "${4:-key}"
}
state() { (cd "$COPY" 2>/dev/null && find . -type f | sort | while IFS= read -r f; do echo "$f $(sum < "$f")"; done); }
notes() { cat "$T/notes" 2>/dev/null | grep -c "decision ledger have a fault"; }
connections() { grep -c ledger-checkpoints "$T/calls"; }
ready() { # one backup and three ledger checkpoints, fetched; then a new backup
  reset; mkdir -p "$HERE_DIR"; cp "$T/key.signers" "$HERE_DIR/ledger-signers"
  put "$(day 1)"; point agent_ops 3; point agent_ops_plant 14; point agent_ops_plant 16; fetch
  before="$(state)"; put "$(day 2)"; rm -f "${T:?}/calls" "${T:?}/notes" "${REPO:?}/.state/backup-fetched"
}
F3=agent_ops/$(rec 3); F14=agent_ops_plant/$(rec 14); F16=agent_ops_plant/$(rec 16); F17=agent_ops_plant/$(rec 17)
backups_as_before() { [[ "$out" == "1 backups fetched"* ]] && same "$(day 2)" && marked && clean; }
fault() { # $1 = what, $2 = the line; the copies here stay as they are
  fetch
  local line="$2"
  check "$1 -> one line, exit 1, one notification, copies and backups as before" '[[ $rc -eq 1 && "$out" == "1 backups fetched
fetch-backups: ledger: $line" && "$(state)" == "$before" && $(notes) -eq 1 ]] && backups_as_before'
}

reset; put "$(day 1)"; point agent_ops 3; fetch
check "no ledger-signers: silent, no folder, no further connection" '[[ $rc -eq 0 && "$out" == "1 backups fetched" && ! -e "$COPY" && $(connections) -eq 0 ]]'
ready
check "new ones are fetched, text and signature, as on the server" '[[ -n "$before" && $(state | wc -l) -eq 6 ]] && diff -r "$THERE" "$COPY" >/dev/null'
fetch
check "again: silent about the ledger, one connection for it" '[[ $rc -eq 0 && "$out" == "1 backups fetched" && "$(state)" == "$before" && $(connections) -eq 1 && $(notes) -eq 0 ]] && backups_as_before'
for n in $(seq 20 39); do point agent_ops_plant "$n"; done; rm "$T/calls"; fetch
check "20 new ones: two connections" '[[ $rc -eq 0 && "$out" == "20 new ledger checkpoint(s) fetched" && $(connections) -eq 2 ]] && diff -r "$THERE" "$COPY" >/dev/null'
status
check "--status names the newest one of each database" '[[ $rc -eq 0 && "$out" == "newest backup: "*"
newest ledger checkpoint of agent_ops: record 3, signed 2027-01-12T04:30:07Z
newest ledger checkpoint of agent_ops_plant: record 39, signed 2027-01-12T04:30:07Z" ]]'
rm -rf "${COPY:?}"; status
check "--status with ledger-signers and no copy" '[[ $rc -eq 0 && "$out" == "newest backup: "*"
ledger checkpoints: none copied yet" ]]'

ready; rm "$THERE/$F14" "$THERE/$F14.sig"; fault "gone on the server" "checkpoint $F14 is here, but gone on the server"
ready; rm -r "$THERE/agent_ops"; fault "the folder of a database is gone" "checkpoint $F3 is here, but gone on the server"
ready; rm -r "$THERE"; fault "the whole folder is gone" "checkpoint $F3 is here, but gone on the server
fetch-backups: ledger: checkpoint $F14 is here, but gone on the server
fetch-backups: ledger: checkpoint $F16 is here, but gone on the server"
ready; point agent_ops_plant 14 changed; fault "changed and signed again with the real key" "checkpoint $F14 is not the same on the server any more"
ready; echo x >> "$THERE/$F14"; fault "only the text is another one" "checkpoint $F14 is not the same on the server any more"
ready; echo x >> "$THERE/$F14.sig"; fault "only the signature is another one" "checkpoint $F14 is not the same on the server any more"
ready; rm "$THERE/$F14.sig"; fault "only the signature is gone" "checkpoint $F14 is not the same on the server any more"
INVALID="checkpoint $F17 has no valid signature"
ready; point agent_ops_plant 17 "" other; fault "new, signed with another key" "$INVALID"
ready; point agent_ops_plant 17; rm "$THERE/$F17.sig"; fault "new without a signature" "$INVALID"
ready; point agent_ops_plant 17; echo x >> "$THERE/$F17"; fault "new and edited" "$INVALID"
ready; cp "$THERE/$F14" "$THERE/$F17"; cp "$THERE/$F14.sig" "$THERE/$F17.sig"; fault "an old one under a new number" "$INVALID"
ready; cp "$THERE/$F16" "$THERE/agent_ops/$(rec 16)"; cp "$THERE/$F16.sig" "$THERE/agent_ops/$(rec 16).sig"; fault "one of another database" "checkpoint agent_ops/$(rec 16) has no valid signature"
ready; { cat "$THERE/$F14"; head -c 5000 /dev/zero; } > "$THERE/$F17"; sign "$THERE/$F17" key; fault "a file that is too big" "$INVALID"
ready; point agent_ops_plant 17; head -c 5000 /dev/zero | tr '\0' '\n' >> "$THERE/$F17.sig"; fault "a signature that is too big" "$INVALID"
ready; FAKE_LEDGER=3 fault "a server that answers and gives no list" "the server gave no list of its checkpoints (exit 3)"
ready; point agent_ops_plant 14 changed; point agent_ops_plant 17; point agent_ops 4 "" other; fetch
check "a good new one is taken next to two faults" '[[ $rc -eq 1 && $(grep -c "ledger: checkpoint" <<<"$out") -eq 2 && "$out" == *"1 new ledger checkpoint(s) fetched"* && -e "$COPY/$F17" && ! -e "$COPY/agent_ops/$(rec 4)" && $(notes) -eq 1 ]]'

# Names from the server are data. A signature without its text is an unfinished one
ready; mkdir -p "$THERE/My Data" "$THERE/-rf" "$THERE/a;touch x" "$THERE/new_one"
for d in "My Data" "-rf" "a;touch x"; do cp "$THERE/$F3" "$THERE/$d/$(rec 3)"; cp "$THERE/$F3.sig" "$THERE/$d/$(rec 3).sig"; done
cp "$THERE/$F3" "$THERE/$(rec 3)"; cp "$THERE/$F3" "$THERE/agent_ops/record-3.txt"; echo half > "$THERE/agent_ops/$(rec 5).partial"
cp "$THERE/$F3.sig" "$THERE/agent_ops/$(rec 5).sig"; fetch
check "strange folders and names, .partial and a lone signature are ignored" '[[ $rc -eq 0 && "$out" == "1 backups fetched" && "$(state)" == "$before" && -z "$(find "$T" -name x)" ]]'
ready; mv "$SSH" "$T/plain-ssh"
cat > "$SSH" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"
for last; do :; done
case "$last" in *base64*) ;; *ledger-checkpoints*) h="$(printf '%064d' 1)"; for n in ../../evil/record-000000000001.txt /etc/passwd "./a\$(touch x)/record-000000000001.txt" "./a/../record-000000000001.txt"; do printf '%s  %s\n' "$h" "$n"; done ;; esac
exec "$d/plain-ssh" "$@"
FAKE
chmod +x "$SSH"; fetch; mv "$T/plain-ssh" "$SSH"
check "hostile names are never a path here" '[[ $rc -eq 0 && "$out" == "1 backups fetched" && "$(state)" == "$before" && -z "$(find "$T" -name x -o -name evil)" ]]'

# Many faults, and one notification in 24 hours
ready; for n in $(seq 20 31); do point agent_ops "$n"; done; fetch; rm -r "$THERE/agent_ops"; rm -f "$T/notes"; fetch
check "13 faults: 10 lines, then the number of the others" '[[ $rc -eq 1 && $(grep -c "gone on the server" <<<"$out") -eq 10 && "$out" == *"fetch-backups: ledger: and 3 more" && $(notes) -eq 1 ]]'
fetch
check "the next run: the log has it, no second notification" '[[ $rc -eq 1 && "$out" == *"ledger: and 3 more" && $(notes) -eq 1 ]]'
echo $(($(date +%s) - 86300)) > "$HERE_DIR/.ledger-notified"; fetch
check "after 23 hours: still one" '[[ $rc -eq 1 && $(notes) -eq 1 ]]'
echo $(($(date +%s) - 86401)) > "$HERE_DIR/.ledger-notified"; fetch
check "after 24 hours: the second" '[[ $rc -eq 1 && $(notes) -eq 2 ]]'
check "the notification has no name" '! grep -qE "agent_ops|record|[0-9]{3}" "$T/notes"'

# However the backups end, the ledger checkpoints are compared (C6), and a broken connection is no fault of the ledger
gone() { rm "$THERE/$F14" "$THERE/$F14.sig"; }
compared() { [[ $rc -eq 1 && "$out" == *"ledger: checkpoint $F14 is here, but gone on the server" && $(notes) -eq 1 ]] && clean; }
ready; gone; rm -rf "${SERVER:?}"; fetch; check "compared: no backup there" 'compared && [[ "$out" == *"the server has no backup"* ]]'
ready; rm -rf "${SERVER:?}"; fetch; check "no backup there and no fault: exit 0 as before" '[[ $rc -eq 0 && "$out" == "fetch-backups: the server has no backup" ]]'
ready; gone; echo x >> "$SERVER/$(day 2)"; fetch; check "compared: a wrong checksum" 'compared && [[ "$out" == *"wrong checksum"* ]] && ! marked'
ready; gone; put agent-ops-20990101T000000Z.tar.age; fetch; check "compared: a name from the future" 'compared && [[ "$out" == *"in the future"* ]] && ! marked'
ready; gone; FAKE_BREAK=1 fetch; check "compared: a broken transfer" 'compared && [[ "$out" == *"broke off"* ]] && ! marked'
ready; gone; mv "$REPO/ops/backup.sh" "$T/b"; fetch; mv "$T/b" "$REPO/ops/backup.sh"; check "compared: the server can not name its backup folder" 'compared && [[ "$out" == *"could not name its backup folder"* ]]'
ready; gone; mv "$REPO/ops/backup.sh" "$T/b"; printf '#!/bin/sh\necho relative\n' > "$REPO/ops/backup.sh"; chmod +x "$REPO/ops/backup.sh"; fetch; mv "$T/b" "$REPO/ops/backup.sh"
check "compared: a wrong backup folder" 'compared && [[ "$out" == *"absolute backup folder"* ]]'
ready; echo x >> "$SERVER/$(day 2)"; fetch
check "a fault of the backups alone is still exit 1, without a word about the ledger" '[[ $rc -eq 1 && "$out" != *ledger* && $(notes) -eq 0 ]]'
ready; FAKE_LEDGER=255 fetch
check "the connection breaks before the list -> one line, exit 1, no notification" '[[ $rc -eq 1 && "$out" == "1 backups fetched
fetch-backups: ledger: the checkpoints could not be compared: Connection closed." && $(notes) -eq 0 ]] && backups_as_before'
ready; point agent_ops_plant 17; FAKE_LEDGER_FETCH=255 fetch
check "the connection breaks before the new ones -> the same" '[[ $rc -eq 1 && "$out" == *"ledger: the new checkpoints could not be fetched: Connection closed." && $(notes) -eq 0 && "$(state)" == "$before" ]] && backups_as_before'
fetch; check "and the next run gets them" '[[ $rc -eq 0 && "$out" == "1 new ledger checkpoint(s) fetched" && -e "$COPY/$F17" ]]'
ready; FAKE_SSH_ERROR="ssh: connect to host server port 22: Operation timed out" fetch
check "a server out of reach stays silent" '[[ $rc -eq 0 && -z "$out" ]]'
ready; point agent_ops_plant 17; echo half > "$COPY/$F17.sig"; echo half > "$COPY/$F17.partial"; fetch
check "a copy that broke off here is made up for" '[[ $rc -eq 0 ]] && diff -r "$THERE" "$COPY" >/dev/null'
ready; cat "$T/other.signers" >> "$HERE_DIR/ledger-signers"; point agent_ops_plant 17 "" other; fetch
check "after a change of the key: the new key is known, the old copies stay valid" '[[ $rc -eq 0 && -e "$COPY/$F17" ]]'

if grep -nE 'declare -A|mapfile|readarray|\$\{[a-z]+(,,|\^\^)' "$HERE/../fetch-backups.sh"; then found=1; else found=0; fi
check "nothing that Bash 3.2 does not know" '[[ $found -eq 0 ]]'

echo "fetch-backups: passed $pass, failed $fail (bash $BASH_VERSION)"
[[ $fail -eq 0 ]]
