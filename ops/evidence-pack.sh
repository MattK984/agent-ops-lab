#!/usr/bin/env bash
# Write the evidence pack of one finding, as JSON and as Markdown (PROJ-31, docs/cve-triage/evidence.md).
#   ops/evidence-pack.sh CVE HOST [--at TIME] [--out FOLDER]
# For the database of CVE_DB, as the service cve-triage uses it. Default folder: .state/evidence-packs/ (not in git).
#
# Guardrails:
#   - read-only for database and ledger checkpoints. Started by hand, no job.
#   - this host checks the signatures (ops/ledger-check.sh --list). No container gets the key or its path.
#   - both files or none, and never over an existing one. They have names and free text of decisions: mode 600.
#   - the output says where the files are, not what is in them.
#
# Exit codes: 0 written, whatever the results are · 1 unknown pair · 2 not written
set -uo pipefail
umask 077
export LC_ALL=C

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${AGENT_OPS_ENV_FILE:-$REPO_DIR/.env}"
DOCKER="${DOCKER:-docker}"
CVE_ID='^CVE-[0-9]{4}-[0-9]{4,19}$'
HOST_ID='^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' # as in dashboard/src/lib/params.ts
DATABASE_NAME='^[a-z][a-z0-9_]{0,62}$'      # as in ops/ledger-check.sh
AT_LINE='^    "at": "([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z",?$'

work=""
target=""  # the two files without their ending
partial="" # the same, not finished: hidden, beside them
cleanup() {
  if [[ -n "$partial" ]]; then
    # the JSON is from this run (the same file), but the Markdown did not follow
    if [[ "$target.json" -ef "$partial.json" && ! "$target.md" -ef "$partial.md" ]]; then rm -f "${target:?}.json"; fi
    rm -f "${partial:?}.json" "${partial:?}.md"
  fi
  [[ -z "$work" ]] || rm -rf "${work:?}"
}
trap cleanup EXIT
trap 'exit 2' HUP INT TERM
die() { echo "evidence-pack: $1" >&2; exit 2; }
# The extra space: tr of uutils 0.7 does not count it as printable (as in backup.sh)
printable() { tr -cd '[:print:] \n' | cut -c1-300; }
# One line: the one of our own program if there is one, otherwise the first one (Docker, Compose)
reason() { printable <"$1" | grep -m 1 '^refusing: ' || printable <"$1" | grep -m 1 . || echo "no reason given"; }

# A setting as Compose reads it: the shell wins, also with an empty value, then .env
setting() {
  local line
  if [[ -n "${!1+set}" ]]; then
    printf '%s' "${!1}"
    return
  fi
  [[ -r "$ENV_FILE" ]] || return 0
  line="$(grep -E "^[[:space:]]*$1=" "$ENV_FILE" | tail -n 1)"
  line="${line#*=}"
  printf '%s' "${line//[[:space:]\"\']/}"
}

in_container() { # $@ = the command after `python -m cve_triage.evidence`
  CVE_DB="$database" "$DOCKER" compose --progress quiet run --rm -T "${options[@]}" cve-triage \
    python -m cve_triage.evidence "$@"
}

usage="usage: ops/evidence-pack.sh CVE HOST [--at TIME] [--out FOLDER]"
[[ $# -ge 2 ]] || die "$usage"
cve="$1" host="$2"
shift 2
at=() out="$REPO_DIR/.state/evidence-packs"
while [[ $# -gt 0 ]]; do
  [[ $# -ge 2 && -n "$2" ]] || die "$usage"
  case "$1" in
    --at) at=("--at=$2") ;;
    --out) out="$2" ;;
    *) die "$usage" ;;
  esac
  shift 2
done
# Both become part of a file name
[[ "$cve" =~ $CVE_ID ]] || die "the first argument must be a CVE id, such as CVE-2027-0001"
[[ "$host" =~ $HOST_ID ]] || die "the second argument must be a host id: letters, digits, dot, _ and -"
[[ "$out" == /* ]] || out="$PWD/$out"

database="$(setting CVE_DB)"
database="${database:-$(setting POSTGRES_DB)}"
database="${database:-agent_ops}"
[[ "$database" =~ $DATABASE_NAME ]] || die "the name of the database (CVE_DB) must have only a-z, 0-9 and _"

cd "$REPO_DIR" || die "the folder of the repo can't be opened"
work="$(mktemp -d "${TMPDIR:-/tmp}/agent-ops-evidence.XXXXXX" 2>/dev/null)" || die "no place for a temporary folder"

# ---------------------------------------------------------------- 1. the signed ledger checkpoints
signatures=(--checkpoints -)
bash "$REPO_DIR/ops/ledger-check.sh" --list "$database" >"$work/signatures" 2>"$work/err"
rc=$?
case $rc in
  0) ;;
  1) echo "evidence-pack: a signature is broken: $(reason "$work/err")" >&2 ;;
  *) # not checked: only a key that is not set up is no news
    signatures=()
    : >"$work/signatures"
    [[ $rc -eq 3 ]] || echo "evidence-pack: the signatures are not checked: $(reason "$work/err")" >&2
    ;;
esac

# ---------------------------------------------------------------- 2. the evidence pack, in the container
options=()
in_container pack "$cve" "$host" "${at[@]}" "${signatures[@]}" \
  <"$work/signatures" >"$work/pack.json" 2>"$work/err"
rc=$?
if [[ $rc -eq 1 ]] && grep -qxF "Unknown pair" "$work/err"; then # Docker's own failures end with 1 too
  echo "evidence-pack: unknown pair: $cve on $host has no analysis in $database" >&2
  exit 1
fi
[[ $rc -eq 0 ]] || die "the facts could not be read (exit $rc): $(reason "$work/err")"
at_line="$(grep -E "$AT_LINE" "$work/pack.json")"
[[ "$at_line" =~ $AT_LINE ]] || die "strange answer of the container, nothing is written"
time="$(printf '%s' "${BASH_REMATCH[@]:1:3}" T "${BASH_REMATCH[@]:4:3}" Z)"

options=(--no-deps) # `render` needs no database
in_container render <"$work/pack.json" >"$work/pack.md" 2>"$work/err" ||
  die "the Markdown could not be made: $(reason "$work/err")"
sha256="$(sha256sum <"$work/pack.json")"
tail -n 1 "$work/pack.md" | grep -qF "${sha256%% *}" || die "the Markdown does not name the hash of its JSON, nothing is written"

# ---------------------------------------------------------------- 3. both files, or none
name="evidence-$cve-$host-$time"
mkdir -p "$out" 2>/dev/null && [[ -d "$out" && -w "$out" ]] || die "the folder for the files can't be written"
target="$out/$name"
for file in "$target.json" "$target.md"; do
  [[ ! -e "$file" && ! -L "$file" ]] || die "${file##*/} exists already, nothing is written"
done
partial="$out/.$name.partial.$$"
cat "$work/pack.json" >"$partial.json" 2>/dev/null && cat "$work/pack.md" >"$partial.md" 2>/dev/null ||
  die "the files could not be written"
# `ln` fails if the name exists, so nothing is overwritten, also if two runs end at the same moment
ln -T "$partial.json" "$target.json" 2>/dev/null && ln -T "$partial.md" "$target.md" 2>/dev/null ||
  die "the files could not be written"
echo "evidence-pack: written to $target.json and $name.md"
