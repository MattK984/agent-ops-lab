#!/usr/bin/env bash
# The copy outside: fetch the backups of the server to this computer (PROJ-25, docs/backup.md), and compare its signed
# ledger checkpoints with the copies here (PROJ-29, docs/cve-triage/ledger.md).
#   fetch-backups.sh <ssh target> [<repo folder on the server>] [<local folder>]
#   fetch-backups.sh --status [<local folder>]    # newest local backup and ledger checkpoints, without a connection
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
#   - ledger checkpoints only with the file ledger-signers in the local folder. A person puts the public keys there, and
#     they are never fetched. A copy here is never changed or deleted. A fault there never stops the backups, and a fault
#     of the backups never stops the comparison.
set -uo pipefail
umask 077
export LC_ALL=C

SSH="${SSH:-ssh}"
OSASCRIPT="${OSASCRIPT:-osascript}"
KEEP=14
BACKUP_NAME='^agent-ops-[0-9]{4}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9]Z\.tar\.age$' # as in ops/backup.sh
SHA256='^[0-9a-f]{64}$'
SIGNER=agent-ops-ledger # namespace and identity of the signature, as in ops/ledger-check.sh
MAX_BYTES=4096          # of a ledger checkpoint and of its signature; they have about 160 and 310
COPY_NAME='^\./[a-z][a-z0-9_]{0,62}/record-[0-9]{12}\.txt$' # a ledger checkpoint, seen from the folder of all databases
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

ledger_status() { # the newest ledger checkpoint of each database
  local path db when found=0
  if [[ ! -e "$signers" ]]; then
    echo "ledger checkpoints: not set up, there is no ledger-signers in $folder"
    return 0
  fi
  while IFS= read -r path; do
    db="${path#./}"
    db="${db%%/*}"
    found=1
    when="$(sed -n '5s/^signed //p' "$store/$path" | tr -cd '0-9TZ:-' | cut -c1-20)"
    path="${path##*/record-}"
    echo "newest ledger checkpoint of $db: record $((10#${path%.txt})), signed $when"
  done < <(cd "$store" 2>/dev/null && printf '%s\n' ./*/record-*.txt | grep -E "$COPY_NAME" | sort -r | awk -F/ '!seen[$2]++' | sort)
  [[ $found -eq 1 ]] || echo "ledger checkpoints: none copied yet"
}

# ---------------------------------------------------------------- arguments
[[ $# -ge 1 && $# -le 3 ]] || usage
if [[ "$1" == --status ]]; then
  [[ $# -le 2 ]] || usage
  folder="${2:-$HOME/Backups/agent-ops}"
  signers="$folder/ledger-signers"
  store="$folder/ledger-checkpoints"
  status
  ledger_status
  exit 0
fi
target="$1"
repo="${2:-/opt/agent-ops}"
folder="${3:-$HOME/Backups/agent-ops}"
signers="$folder/ledger-signers"
store="$folder/ledger-checkpoints"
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
no_answer() {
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

sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

# The body is a subshell: however the backups end, the ledger checkpoints are compared after them
fetch_backups() ( # $1 = exit code of the first contact
  [[ "$1" -eq 0 ]] || die "the server could not name its backup folder: $(reason)"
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
  fetched=0
  notify_fetched() {
    [[ $fetched -gt 0 ]] || return 0
    echo "$fetched backups fetched"
    "$OSASCRIPT" -e "display notification \"$fetched backups fetched\" with title \"agent-ops\"" >/dev/null 2>&1 </dev/null || true
  }
  broken() {
    notify_fetched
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
  notify_fetched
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
)

# ---------------------------------------------------------------- signed ledger checkpoints
# What is here must be there, unchanged. What is new there is taken only with a valid signature.
ledger_fault() { printf '%s\n' "$1" >>"$work/faults"; }

# A list of `hash  ./DATABASE/record-NUMBER.txt[.sig]`. Texts before signatures: the server writes a text last
list_command() { # $1 = folder, for a single-quoted string
  # No folder: no ledger checkpoints there. No list at all is a fault, so it needs another exit code
  printf '%s' "cd '$1' 2>/dev/null || exit 0; if command -v sha256sum >/dev/null; then s=sha256sum; else s='shasum -a 256'; fi; "
  # shellcheck disable=SC2016 # $s is for the server
  printf '%s' 'command -v ${s%% *} >/dev/null || exit 3; $s ./*/record-*.txt ./*/record-*.txt.sig 2>/dev/null; exit 0'
}
known_names() { # names are data: only the exact pattern, and a name once
  grep -E '^[0-9a-f]{64}  \./[a-z][a-z0-9_]{0,62}/record-[0-9]{12}\.txt(\.sig)?$' | sort -u -k 2
}

# Prints `new|gone|changed ./DATABASE/record-NUMBER.txt`, in the order of the names
compare_lists() { # $1 = here, $2 = there
  awk '
    { file = $2; text = file; sub(/\.sig$/, "", text) }
    FILENAME == ARGV[1] { here[file] = $1; if (file == text) texts[text]; next }
    { there[file] = $1; if (file == text) texts[text] }
    END {
      for (t in texts) {
        if (!(t in here)) print "new " t
        else if (!(t in there)) print "gone " t
        else if (here[t] != there[t] || here[t ".sig"] != there[t ".sig"]) print "changed " t
      }
    }' "$1" "$2" | sort -k 2
}

# As in ops/ledger-check.sh: the five lines with this database and number, and a valid signature
checkpoint_is_valid() { # $1 = file, $2 = its signature, $3 = database, $4 = number of 12 digits
  local file hash when
  for file in "$1" "$2"; do
    [[ -s "$file" && $(wc -c <"$file") -le $MAX_BYTES ]] || return 1
  done
  hash="$(sed -n '4s/^hash //p' "$1")"
  when="$(sed -n '5s/^signed //p' "$1")"
  [[ "$hash" =~ $SHA256 && "$when" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || return 1
  [[ $((10#$4)) -gt 0 ]] || return 1
  printf 'agent-ops ledger checkpoint v1\ndatabase %s\nrecord %s\nhash %s\nsigned %s\n' "$3" "$((10#$4))" "$hash" "$when" |
    cmp -s - "$1" || return 1
  ssh-keygen -Y verify -f "$signers" -I "$SIGNER" -n "$SIGNER" -s "$2" <"$1" >/dev/null 2>&1
}

decode() { # one file of the transfer. Older macOS knows only -D
  awk -v name="$1" '$1 == name { print $2; exit }' "$work/transfer" >"$work/encoded"
  base64 -d <"$work/encoded" 2>/dev/null || base64 -D <"$work/encoded" 2>/dev/null
}

# Signature first, text last: only the text makes it a copy, so the next run makes up for one that breaks off
store_copy() { # $1 = database, $2 = number of 12 digits; never over an existing one
  local target="$store/$1/record-$2.txt"
  mkdir -p "$store/$1" && [[ ! -e "$target" ]] &&
    cp "$work/text.sig" "$target.sig.partial" && cp "$work/text" "$target.partial" &&
    mv -f "$target.sig.partial" "$target.sig" && mv "$target.partial" "$target"
}

# All new ones come over one connection, a line of base64 per file. At most 1000 per run, because a command has a limit
fetch_new() { # $work/new: ./DATABASE/record-NUMBER.txt
  local path db number command rc taken=0 result=0
  command="cd '$repo/.state/ledger-checkpoints' || exit 3; for f in"
  while IFS= read -r path; do command="$command $path $path.sig"; done <"$work/new"
  command="$command; do printf '%s ' \"\$f\"; head -c $((MAX_BYTES + 1)) \"\$f\" | base64 | tr -d '\\n'; echo; done; exit 0"
  remote "$command" | head -c 20000000 >"$work/transfer"
  rc=${PIPESTATUS[0]}
  if [[ $rc -eq 255 ]]; then
    say "ledger: the new checkpoints could not be fetched: $(reason)"
    return 1
  fi
  while IFS= read -r path <&3; do
    db="${path#./}"
    db="${db%%/*}"
    number="${path##*/record-}"
    number="${number%.txt}"
    decode "$path" >"$work/text"
    decode "$path.sig" >"$work/text.sig"
    if ! checkpoint_is_valid "$work/text" "$work/text.sig" "$db" "$number"; then
      ledger_fault "checkpoint ${path#./} has no valid signature"
      continue
    fi
    if store_copy "$db" "$number" 2>/dev/null; then
      taken=$((taken + 1))
    else
      say "ledger: checkpoint ${path#./} could not be written"
      result=1
    fi
  done 3<"$work/new"
  [[ $taken -eq 0 ]] || echo "$taken new ledger checkpoint(s) fetched"
  return "$result"
}

# At most one in 24 hours, a fixed sentence without names. The time is written first: without it there would be one per run
notify_ledger() {
  local last now
  now="$(date +%s)"
  last="$(cat "$folder/.ledger-notified" 2>/dev/null)"
  if [[ "$last" =~ ^[0-9]{1,12}$ && $((now - 10#$last)) -ge 0 && $((now - 10#$last)) -lt 86400 ]]; then return 0; fi
  { echo "$now" >"$folder/.ledger-notified"; } 2>/dev/null || return 0
  "$OSASCRIPT" -e 'display notification "The signed checkpoints of the decision ledger have a fault. See the log of fetch-backups" with title "agent-ops"' \
    >/dev/null 2>&1 </dev/null || true
}

compare_ledger_checkpoints() {
  local rc kind path result=0 total
  [[ -e "$signers" ]] || return 0
  : >"$work/faults"
  remote "$(list_command "$repo/.state/ledger-checkpoints")" | head -c 20000000 >"$work/there.raw"
  rc=${PIPESTATUS[0]}
  if [[ $rc -eq 255 ]]; then
    say "ledger: the checkpoints could not be compared: $(reason)"
    return 1
  fi
  if [[ $rc -ne 0 ]]; then
    ledger_fault "the server gave no list of its checkpoints (exit $rc)"
  else
    known_names <"$work/there.raw" >"$work/there"
    (cd "$store" 2>/dev/null && sha256 ./*/record-*.txt ./*/record-*.txt.sig 2>/dev/null) | known_names >"$work/here"
    compare_lists "$work/here" "$work/there" >"$work/differences"
    while read -r kind path; do
      case "$kind" in
        gone) ledger_fault "checkpoint ${path#./} is here, but gone on the server" ;;
        changed) ledger_fault "checkpoint ${path#./} is not the same on the server any more" ;;
      esac
    done <"$work/differences"
    sed -n 's/^new //p' "$work/differences" | head -n 1000 >"$work/new"
    if [[ -s "$work/new" ]]; then fetch_new || result=1; fi
  fi
  [[ -s "$work/faults" ]] || return "$result"
  while IFS= read -r path; do say "ledger: $path"; done < <(head -n 10 "$work/faults")
  total=$(($(wc -l <"$work/faults")))
  [[ $total -le 10 ]] || say "ledger: and $((total - 10)) more"
  notify_ledger
  return 1
}

# ---------------------------------------------------------------- the run
dir="$(remote "'$repo/ops/backup.sh' --dir")"
contact=$?
[[ $contact -ne 255 ]] || no_answer
result=0
fetch_backups "$contact" || result=1
compare_ledger_checkpoints || result=1
exit "$result"
