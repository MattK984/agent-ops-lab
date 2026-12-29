#!/usr/bin/env bash
# The copy outside: fetch the backups of the server to this computer (PROJ-25, docs/backup.md).
#   fetch-backups.sh <ssh target> [<repo folder on the server>] [<local folder>]
#   fetch-backups.sh --status [<local folder>]    # newest local backup and its age, without a connection
# Defaults: /opt/agent-ops and ~/Backups/agent-ops. Runs with the Bash 3.2 and the BSD tools of macOS and needs no
# other file of the repo, so it can be copied. ops/launchd/ has a template that starts it every 5 minutes.
#
# Guardrails:
#   - a server out of reach is the normal case: exit 0 without output. Every other fault is one line and exit 1.
#   - never waits for input, never accepts an unknown host key.
#   - names from the server are data: only the exact pattern of a backup name is used, and none from the future.
#   - a file gets its name only after its checksum was right. Before that it is called .partial.
#   - deletes a local backup only above 14, and nothing if the server lists none or anything went wrong.
#   - the only thing it changes on the server is .state/backup-fetched, after a check of all files.
set -uo pipefail
umask 077
export LC_ALL=C

SSH="${SSH:-ssh}"
OSASCRIPT="${OSASCRIPT:-osascript}"
KEEP=14
BACKUP_NAME='^agent-ops-[0-9]{4}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9]Z\.tar\.age$' # as in ops/backup.sh
SHA256='^[0-9a-f]{64}$'
SCRIPT="${0##*/}"

say() { echo "fetch-backups: $1" >&2; }
die() { say "$1"; exit 1; }
usage() { die "usage: $SCRIPT <ssh target> [<repo folder on the server>] [<local folder>] | --status [<local folder>]"; }

local_backups() { # newest first, by the time in the name
  local path name
  for path in "$folder"/agent-ops-*.tar.age; do
    name="${path##*/}"
    if [[ -f "$path" && "$name" =~ $BACKUP_NAME ]]; then printf '%s\n' "$name"; fi
  done | sort -r
}

status() {
  local newest when age total
  newest="$(local_backups | sed -n 1p)"
  [[ -n "$newest" ]] || die "no backup in $folder"
  when="${newest:10:15}"
  # BSD date, then GNU date
  when="$(date -j -u -f %Y%m%dT%H%M%S "$when" +%s 2>/dev/null ||
    date -u -d "${when:0:8} ${when:9:2}:${when:11:2}:${when:13:2}" +%s 2>/dev/null)" || die "the age of $newest is unknown"
  age=$(($(date +%s) - when))
  [[ $age -ge 0 ]] || age=0
  total="$(local_backups | wc -l)"
  echo "newest backup: $newest, $((age / 86400)) days $((age % 86400 / 3600)) hours old ($((total)) in $folder)"
}

# ---------------------------------------------------------------- arguments
[[ $# -ge 1 && $# -le 3 ]] || usage
if [[ "$1" == --status ]]; then
  [[ $# -le 2 ]] || usage
  folder="${2:-$HOME/Backups/agent-ops}"
  status
  exit 0
fi
target="$1"
repo="${2:-/opt/agent-ops}"
folder="${3:-$HOME/Backups/agent-ops}"
[[ -n "$target" && "$target" != -* && "$target" != *[[:space:]]* ]] || usage
# These paths go into a command on the server, in single quotes
plain_path() { [[ "$1" == /?* && "$1" != *[[:cntrl:]\'\\]* ]]; }
plain_path "$repo" || die "the repo folder on the server must be an absolute path without quotes"
{ mkdir -p "$folder" && chmod 700 "$folder"; } 2>/dev/null || die "the folder $folder can't be created or made private"

# ---------------------------------------------------------------- one run at a time (macOS has no flock)
lock="$folder/.fetch-lock"
lock_is_stale() {
  local pid
  pid="$(cat "$lock/pid" 2>/dev/null)"
  # No number yet: the other run has just started, or it was killed at that moment
  [[ "$pid" =~ ^[0-9]+$ ]] || { [[ -n "$(find "$lock" -prune -mmin +1 2>/dev/null)" ]]; return; }
  kill -0 "$pid" 2>/dev/null || return 0
  # After a restart the number can belong to another program
  case "$(ps -p "$pid" -o command= 2>/dev/null)" in "" | *"$SCRIPT"*) return 1 ;; *) return 0 ;; esac
}
if ! mkdir "$lock" 2>/dev/null; then
  [[ -d "$lock" ]] || die "the lock $lock can't be made"
  if lock_is_stale; then rm -rf "${lock:?}"; fi
  mkdir "$lock" 2>/dev/null || { say "another run is still busy"; exit 0; }
fi
work=""
clean_up() {
  [[ -z "$work" ]] || rm -rf "${work:?}"
  rm -rf "${lock:?}"
}
trap clean_up EXIT
echo $$ >"$lock/pid" || die "the lock $lock can't be written"
work="$(mktemp -d "${TMPDIR:-/tmp}/agent-ops-fetch.XXXXXX" 2>/dev/null)" || die "no place for a temporary folder"

# ---------------------------------------------------------------- the server
# One command on the server. If the network goes away, ssh gives up after about 15 seconds.
remote() {
  "$SSH" -T -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
    "$target" "$1" </dev/null 2>"$work/err"
}
reason() { tr -cd '[:print:] \n' <"$work/err" | sed -n '/./h;${x;p;}' | cut -c1-200; } # the last line

# ssh ends with 255 for every fault of its own, so its text decides
first_contact_failed() { # $1 = exit code
  if [[ "$1" -ne 255 ]]; then die "the server could not name its backup folder: $(reason)"; fi
  if grep -qE 'Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED' "$work/err"; then
    die "the host key of the server is unknown or has changed; check it with: ssh $target"
  fi
  if grep -qE 'Permission denied|Too many authentication failures' "$work/err"; then
    die "the server refused the login: $(reason)"
  fi
  if grep -qE 'Could not resolve hostname|timed out|No route to host|Network is unreachable' "$work/err"; then
    exit 0
  fi
  die "no connection to the server: $(reason)"
}

dir="$(remote "'$repo/ops/backup.sh' --dir")" || first_contact_failed $?
if [[ "$dir" == *[[:space:]]* ]] || ! plain_path "$dir"; then die "the server did not name an absolute backup folder"; fi

remote "[ ! -d '$dir' ] || ls -1 '$dir'" >"$work/list" || die "the backups of the server could not be listed: $(reason)"
grep -E "$BACKUP_NAME" "$work/list" | sort -u >"$work/names"
# Nothing newer than tomorrow: such names could push the real copies out. BSD date, then GNU date
tomorrow="$(date -u -v+1d +%Y%m%dT%H%M%S 2>/dev/null || date -u -d '+1 day' +%Y%m%dT%H%M%S 2>/dev/null)" ||
  die "the date of tomorrow is unknown"
failed=0
future=0
: >"$work/complete"
while IFS= read -r name; do
  if [[ "${name:10:15}" > "$tomorrow" ]]; then
    future=$((future + 1))
  elif grep -qxF "$name.sha256" "$work/list"; then # without it the server is not done with this backup
    printf '%s\n' "$name" >>"$work/complete"
  fi
done <"$work/names"
if [[ $future -gt 0 ]]; then
  say "refused: $future backup name(s) on the server have a time in the future; nothing is deleted here"
  failed=1
fi
if [[ ! -s "$work/complete" ]]; then
  [[ $failed -eq 0 ]] || exit 1
  say "the server has no backup"
  exit 0
fi

# ---------------------------------------------------------------- fetch what would be among the newest 14 here
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi; }
fetched=0
notify() {
  [[ $fetched -gt 0 ]] || return 0
  echo "$fetched backups fetched"
  "$OSASCRIPT" -e "display notification \"$fetched backups fetched\" with title \"agent-ops\"" >/dev/null 2>&1 </dev/null || true
}
broken() {
  notify
  die "the transfer of $1 broke off; the next run starts it again: $(reason)"
}

local_backups >"$work/here"
sort -r -u "$work/here" "$work/complete" | head -n "$KEEP" >"$work/newest"
while IFS= read -r name <&3; do
  [[ ! -e "$folder/$name" ]] || continue
  remote "cat '$dir/$name.sha256'" >"$work/sha256" || broken "$name"
  expected="$(head -c 200 "$work/sha256" | sed -n 1p)"
  if [[ ! "${expected%% *}" =~ $SHA256 || "$expected" != "${expected%% *}  $name" ]]; then
    say "the checksum file of $name is not valid; the backup was not fetched"
    failed=1
    continue
  fi
  remote "cat '$dir/$name'" >"$folder/$name.partial" || broken "$name"
  actual="$(sha256 <"$folder/$name.partial")"
  if [[ "${actual%% *}" != "${expected%% *}" ]]; then
    rm -f "${folder:?}/${name:?}.partial"
    say "wrong checksum: $name was damaged and is deleted here"
    failed=1
    continue
  fi
  printf '%s\n' "$expected" >"$folder/$name.sha256" || die "the checksum of $name could not be written"
  mv "$folder/$name.partial" "$folder/$name" || die "$name could not be renamed"
  fetched=$((fetched + 1))
done 3<"$work/newest"
notify
[[ $failed -eq 0 ]] || exit 1

# ---------------------------------------------------------------- everything was right: clean up, tell the server
local_backups | sed "1,${KEEP}d" | while IFS= read -r old; do
  rm -f "${folder:?}/${old:?}" "${folder:?}/${old:?}.sha256"
done
for path in "$folder"/agent-ops-*.tar.age.partial; do
  old="${path##*/}"
  if [[ -f "$path" && "${old%.partial}" =~ $BACKUP_NAME ]]; then rm -f "${folder:?}/${old:?}"; fi
done
remote "mkdir -p '$repo/.state' && touch '$repo/.state/backup-fetched'" ||
  die "the server could not note that the backups were fetched: $(reason)"
