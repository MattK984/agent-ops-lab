#!/usr/bin/env bash
# Check the decision ledger of every estate and sign the end of an intact one (PROJ-29, docs/cve-triage/ledger.md).
#   ops/run-job.sh ledger-daily --force   # the way to start it by hand: with the job lock and the job log
#   ops/ledger-check.sh                   # the job itself, takes no job lock
#   ops/ledger-check.sh --verify          # the same check, signs and writes nothing
#   ops/ledger-check.sh --list DATABASE   # only the signatures of one database, for ops/evidence-pack.sh (PROJ-31):
#                                         # `signatures valid` or `signatures broken`, then the good ones as
#                                         # NUMBER HASH. Asks no container and no database, signs and writes nothing
# Reads LEDGER_SIGNING_KEY from .env: the path of the private key. <path>.signers beside it has the public key(s).
#
# Guardrails:
#   - no container gets the key or its path. The container compares, this host signs.
#   - the answer of the container is data: before signing it has to be exactly a number and a hash.
#   - every database is checked, and each is judged alone. Nothing is signed for one with any fault.
#   - a ledger checkpoint is never overwritten and never deleted. A text without its signature is a fault. A signature
#     without its text is what a run that broke off has left, and does not count.
#   - "broken" needs proof: a bad ledger checkpoint, or the line `Ledger broken` of the container.
#
# Exit codes: 0 all intact · 1 a ledger or ledger checkpoint is broken · 2 something could not be checked, none broken
# With --list: 0 signatures valid · 1 broken · 2 could not be checked (no output) · 3 the key is not set up (no output).
# Its faults go to stderr.
set -uo pipefail
umask 077
export LC_ALL=C

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${AGENT_OPS_ENV_FILE:-$REPO_DIR/.env}"
STORE="$REPO_DIR/.state/ledger-checkpoints"
DOCKER="${DOCKER:-docker}"
SIGNER=agent-ops-ledger # namespace and identity of the signature, as in ops/fetch-backups.sh
MAX_BYTES=4096
DATABASE_NAME='^[a-z][a-z0-9_]{0,62}$' # as in ops/backup.sh
CHECKPOINT_NAME='^record-([0-9]{12})\.txt$'
ANSWER='^([1-9][0-9]{0,11}) ([0-9a-f]{64})$'

broken=0
unchecked=0
work=""
# Also the way out for whatever nobody thought of: never 0, and 1 only with a proven fault
finish() {
  [[ -z "$work" ]] || rm -rf "${work:?}"
  if ((broken)); then exit 1; fi
  if ((unchecked)); then exit 2; fi
  exit "$1"
}
trap 'finish 2' EXIT
die() { echo "ledger-check: $1" >&2; exit 2; }
# The extra space: tr of uutils 0.7 does not count it as printable (as in backup.sh)
printable() { tr -cd '[:print:] \n' | cut -c1-300; }

# LEDGER_SIGNING_KEY, read like BACKUP_DIR in backup.sh. env_value would remove a space and point to another file
key_path() {
  local value
  [[ -r "$ENV_FILE" ]] || return 0
  value="$(grep -E '^[[:space:]]*LEDGER_SIGNING_KEY=' "$ENV_FILE" | tail -n 1)"
  value="${value#*=}"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  if [[ "$value" =~ ^\"(.*)\"$ || "$value" =~ ^\'(.*)\'$ ]]; then value="${BASH_REMATCH[1]}"; fi
  printf '%s' "$value"
}

# $1 = file, $2 = its signature
signature_is_valid() {
  ssh-keygen -Y verify -f "$key.signers" -I "$SIGNER" -n "$SIGNER" -s "$2" <"$1" >/dev/null 2>&1
}

# One line per fault, without the path: it goes to the journal
check_key() {
  local mode public
  key="$(key_path)"
  [[ -n "$key" ]] || die "LEDGER_SIGNING_KEY is empty; set the path of the signing key in .env (docs/cve-triage/ledger.md)"
  [[ "$key" == /?* && "$key" != *[[:space:][:cntrl:]\"\'\\]* ]] ||
    die "LEDGER_SIGNING_KEY must be an absolute path without spaces or quotes"
  command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen is not installed on this host"
  [[ -f "$key" ]] || die "the signing key is missing"
  mode="$(stat -L -c %a "$key" 2>/dev/null)" || die "the rights of the signing key are unknown"
  (((8#$mode & 8#077) == 0)) || die "the signing key is readable for others; use chmod 600"
  [[ -r "$key" ]] || die "the signing key is not readable for this user"
  # An empty passphrase and no terminal: a key with a passphrase fails here and does not ask
  public="$(ssh-keygen -y -P '' -f "$key" </dev/null 2>/dev/null)" ||
    die "the signing key has a passphrase or is not a private key"
  [[ "$public" == "ssh-ed25519 "* ]] || die "the signing key is not an Ed25519 key"
  [[ -f "$key.signers" && -r "$key.signers" && -s "$key.signers" ]] ||
    die "the file with the public keys (.signers beside the signing key) is missing, empty or not readable"
  # Sign and check a made-up text in memory. Otherwise a wrong .signers would look like broken ledger checkpoints
  signature_is_valid <(echo test) <(echo test | ssh-keygen -Y sign -q -f "$key" -n "$SIGNER" 2>/dev/null) ||
    die "the file with the public keys (.signers beside the signing key) does not have the public key of the signing key"
}

psql_in() { # $1 = database, SQL on stdin
  "$DOCKER" compose exec -T postgres sh -c \
    'exec psql -X -q -At -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$1" -f -' _ "$1" 2>"$work/err"
}
reason() { printable <"$work/err" | grep -m 1 . || echo "no reason given"; }

not_checked() { # $1 = database, $2 = why
  echo "$1: $2"
  unchecked=1
}

check_store() {
  [[ ! -e "$STORE" || (-d "$STORE" && -r "$STORE" && -x "$STORE") ]] ||
    die "the folder of the ledger checkpoints can't be read"
}

# Every database with cve.finding_events, and every one with a folder of ledger checkpoints -> $work/estates
find_estates() {
  local db path has
  psql_in postgres >"$work/databases" <<'SQL' || die "the list of databases could not be read: $(reason)"
SELECT datname FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres' ORDER BY 1;
SQL
  : >"$work/found"
  while IFS= read -r db <&3; do
    if [[ ! "$db" =~ $DATABASE_NAME ]]; then
      refuse_name "database" "$db"
      continue
    fi
    if ! has="$(echo "SELECT to_regclass('cve.finding_events') IS NOT NULL;" | psql_in "$db")"; then
      not_checked "$db" "the database could not be read: $(reason)"
    elif [[ "$has" == t ]]; then
      echo "$db" >>"$work/found"
    elif [[ "$has" != f ]]; then
      not_checked "$db" "the database could not be read: strange answer"
    fi
  done 3<"$work/databases"
  check_store
  for path in "$STORE"/* "$STORE"/.[!.]*; do
    [[ -d "$path" ]] || continue
    db="${path##*/}"
    if [[ "$db" =~ $DATABASE_NAME ]]; then echo "$db" >>"$work/found"; else refuse_name "folder of ledger checkpoints" "$db"; fi
  done
  sort -u "$work/found" >"$work/estates"
}

refuse_name() { # $1 = what, $2 = name
  echo "ledger-check: the $1 \"$(printf '%s' "$2" | tr '\n' ' ' | printable)\" can't be checked: use a-z, 0-9 and _ in its name, starting with a letter" >&2
  unchecked=1
}

# The five lines of a ledger checkpoint
checkpoint_text() { # $1 = database, $2 = number, $3 = hash, $4 = time
  printf 'agent-ops ledger checkpoint v1\ndatabase %s\nrecord %s\nhash %s\nsigned %s\n' "$1" "$2" "$3" "$4"
}

# Prints the hash if text and signature are right. As in ops/fetch-backups.sh
checkpoint_hash() { # $1 = file, $2 = its signature, $3 = database, $4 = number of 12 digits
  local file hash when
  for file in "$1" "$2"; do
    [[ -f "$file" && $(wc -c <"$file") -le $MAX_BYTES ]] || return 1
  done
  hash="$(sed -n '4s/^hash //p' "$1")"
  when="$(sed -n '5s/^signed //p' "$1")"
  [[ "$hash" =~ ^[0-9a-f]{64}$ && "$when" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || return 1
  [[ $((10#$4)) -gt 0 ]] && checkpoint_text "$3" "$((10#$4))" "$hash" "$when" | cmp -s - "$1" || return 1
  signature_is_valid "$1" "$2" || return 1
  printf '%s' "$hash"
}

# Judges the ledger checkpoints of one database. Good ones -> $work/good, as `NUMBER HASH`, in the order of numbers
read_checkpoints() { # $1 = database; returns 1 if one is bad or could not be read
  local path name hash result=0
  : >"$work/good"
  [[ -e "$STORE/$1" ]] || return 0
  if [[ ! -r "$STORE/$1" || ! -x "$STORE/$1" ]]; then
    not_checked "$1" "the folder of its ledger checkpoints can't be read"
    return 1
  fi
  for path in "$STORE/$1"/*; do
    name="${path##*/}"
    case "$name" in
      # an unfinished run, or a signature: that one is checked with its text
      record-*.txt.partial | record-*.txt.partial.sig | record-*.txt.sig) continue ;;
      record-* | *.txt) [[ -e "$path" || -L "$path" ]] || continue ;;
      *) continue ;;
    esac
    if [[ -f "$path" && ! -r "$path" ]] || [[ -f "$path.sig" && ! -r "$path.sig" ]]; then
      not_checked "$1" "checkpoint $(printf '%s' "$name" | tr '\n' ' ' | printable) could not be read"
      result=1
    elif [[ "$name" =~ $CHECKPOINT_NAME ]] &&
      hash="$(checkpoint_hash "$path" "$path.sig" "$1" "${BASH_REMATCH[1]}")"; then
      name="${name#record-}"
      echo "$((10#${name%.txt})) $hash" >>"$work/good"
    else
      echo "$1: checkpoint $(printf '%s' "$name" | tr '\n' ' ' | printable) has no valid signature"
      broken=1
      result=1
    fi
  done
  return "$result"
}

# Writes and signs one ledger checkpoint. Signature first, text last: only the text makes it one
write_checkpoint() { # $1 = database, $2 = number, $3 = hash
  local folder="$STORE/$1" number text path
  number="$(printf '%012d' "$2")"
  text="$folder/record-$number.txt"
  { mkdir -p "$folder" && chmod 700 "$STORE" "$folder"; } 2>/dev/null || return 1
  # A text and a signature of two runs at the same time would not fit together
  { exec 8<"$STORE"; } 2>/dev/null && flock -n 8 || return 1
  for path in "$folder"/record-*.txt.partial "$folder"/record-*.txt.partial.sig; do rm -f "$path"; done
  [[ ! -e "$text" && ! -L "$text" ]] || return 1
  # The exit code of `sign` is no proof (it can write nothing and say 0), the check after it is
  checkpoint_text "$1" "$2" "$3" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$text.partial" 2>/dev/null &&
    ssh-keygen -Y sign -q -f "$key" -n "$SIGNER" "$text.partial" </dev/null >/dev/null 2>&1 &&
    [[ "$(checkpoint_hash "$text.partial" "$text.partial.sig" "$1" "$number")" == "$3" ]] &&
    sync "$text.partial" "$text.partial.sig" 2>/dev/null &&
    mv -f "$text.partial.sig" "$text.sig" 2>/dev/null &&
    mv "$text.partial" "$text" 2>/dev/null
  local rc=$?
  [[ $rc -eq 0 ]] || rm -f "$text.partial" "$text.partial.sig"
  exec 8<&-
  return "$rc"
}

check_estate() { # $1 = database
  local db="$1" all_good=1 rc newest answer number hash
  read_checkpoints "$db" || all_good=0
  if ! grep -qxF "$db" "$work/databases"; then
    not_checked "$db" "it has ledger checkpoints, but the database is gone"
    return
  fi
  # --progress quiet: Compose's own lines would stand between those of the command. Its errors still come
  CVE_DB="$db" "$DOCKER" compose --progress quiet run --rm -T cve-triage python -m cve_triage.ledger checkpoint \
    <"$work/good" >"$work/out" 2>"$work/err"
  rc=$?
  printable <"$work/err" | grep . | sed "s/^/$db: /"
  # Docker's own failures end with 1 too
  if [[ $rc -eq 1 ]] && grep -qE '^Ledger broken: [0-9]+ problems?$' "$work/err"; then
    broken=1
    return
  fi
  if [[ $rc -ne 0 ]]; then
    not_checked "$db" "the ledger could not be checked (exit $rc)"
    return
  fi
  answer="$(tr -d '\0' <"$work/out")"
  if ! grep -q '^Ledger intact: ' "$work/err" ||
    [[ -s "$work/out" ]] && ! { [[ "$answer" =~ $ANSWER ]] && printf '%s\n' "$answer" | cmp -s - "$work/out"; }; then
    not_checked "$db" "strange answer of the container, nothing is signed"
    return
  fi
  [[ -n "$answer" ]] || return 0
  number="${answer% *}" hash="${answer#* }"
  newest="$(tail -n 1 "$work/good")"
  newest="${newest% *}"
  if ((number <= ${newest:-0})); then
    not_checked "$db" "strange answer of the container: record $number is not newer than the newest checkpoint"
    return
  fi
  ((all_good && !verify_only)) || return 0
  if write_checkpoint "$db" "$number" "$hash"; then
    echo "$db: checkpoint of record $number is signed"
  else
    not_checked "$db" "the checkpoint of record $number could not be written and signed"
  fi
}

# What the host knows about the ledger checkpoints of one database. Without a proven fault, one that could not be read
# means that nothing is said at all
list_checkpoints() { # $1 = database
  check_store
  read_checkpoints "$1" >&2
  if ((broken)); then
    echo "signatures broken"
  elif ((unchecked)); then
    return
  else
    echo "signatures valid"
  fi && cat "$work/good" || unchecked=1
}

verify_only=0
list_of=""
case "$#:${1:-}" in
  0:) ;;
  1:--verify) verify_only=1 ;;
  2:--list)
    list_of="$2"
    [[ "$list_of" =~ $DATABASE_NAME ]] || die "the name of the database must have only a-z, 0-9 and _"
    if [[ -z "$(key_path)" ]]; then
      echo "ledger-check: LEDGER_SIGNING_KEY is empty, so no signature is checked" >&2
      trap - EXIT
      exit 3
    fi
    ;;
  *) die "usage: ops/ledger-check.sh [--verify | --list DATABASE]" ;;
esac
check_key
cd "$REPO_DIR" || die "the folder of the repo can't be opened"
work="$(mktemp -d "${TMPDIR:-/tmp}/agent-ops-ledger.XXXXXX" 2>/dev/null)" || die "no place for a temporary folder"
if [[ -n "$list_of" ]]; then
  list_checkpoints "$list_of"
  trap - EXIT
  finish 0
fi
find_estates
if [[ ! -s "$work/estates" ]]; then
  ((unchecked)) || die "no estate database found"
  exit 2
fi
while IFS= read -r estate <&4; do
  check_estate "$estate"
done 4<"$work/estates"
trap - EXIT
finish 0
