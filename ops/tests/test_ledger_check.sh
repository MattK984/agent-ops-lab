#!/usr/bin/env bash
# Offline tests for ops/ledger-check.sh and its job (stand-ins for docker and curl, a real ssh-keygen with throwaway
# keys, a copy of ops/ in a temp folder). Called by test_run_job.sh in CI.
#   bash ops/tests/test_ledger_check.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "${T:?}"' EXIT
mkdir -p "$T/repo/ops" "$T/tmp" "$T/keys" "$T/bin"
cp "$HERE"/../*.sh "$T/repo/ops/"
CHECK="$T/repo/ops/ledger-check.sh"; JOB="$T/repo/ops/run-job.sh"
STORE="$T/repo/.state/ledger-checkpoints"; KEY="$T/keys/ledger"
export AGENT_OPS_ENV_FILE="$T/.env" AGENT_OPS_LOCK_FILE="$T/lock" AGENT_OPS_JOB_LOG="$T/jobs.log" TMPDIR="$T/tmp"
export DOCKER="$T/docker" CURL="$T/curl"
# The databases are files in $T/db with one `NUMBER HASH` line per record. NAME.other is no estate. NAME.is has bash
# code for a container that behaves in another way. The rest plays `cve_triage.ledger checkpoint`.
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; echo "${CVE_DB:-} $*" >> "$d/calls"; env >> "$d/environment"
if [[ "$*" == "compose exec"* ]]; then
  [[ ! -e "$d/down" ]] || { echo "service postgres is not running" >&2; exit 1; }
  db="${!#}"; sql="$(cat)"
  case "$sql" in
    "SELECT datname"*) for f in "$d"/db/*; do f="${f##*/}"; [[ "$f" == *.is ]] || echo "${f%.other}"; done | sort -u ;;
    "SELECT to_regclass('cve.finding_events')"*)
      if grep -qs broken-list "$d/db/$db.is"; then echo "psql: error: no way in" >&2; exit 2; fi
      if [[ -e "$d/db/$db" ]]; then echo t; else echo f; fi ;;
    *) echo "unknown SQL" >&2; exit 9 ;;
  esac
  exit
fi
[[ "$*" == "compose --progress quiet run --rm -T cve-triage python -m cve_triage.ledger checkpoint" ]] || exit 9
ledger="$d/db/$CVE_DB"; cat > "$d/stdin.$CVE_DB"
if [[ -e "$ledger.is" ]]; then . "$ledger.is"; fi
n=0; newest=0
while read -r number hash; do
  newest="$number"
  if ! grep -q "^$number " "$ledger"; then echo "record #$number of a signed checkpoint is gone" >&2; n=$((n+1))
  elif ! grep -qx "$number $hash" "$ledger"; then echo "record #$number is not the one of its signed checkpoint" >&2; n=$((n+1)); fi
done < "$d/stdin.$CVE_DB"
if [[ $n -gt 0 ]]; then echo "Ledger broken: $n problems" >&2; exit 1; fi
records="$(grep -c . "$ledger")"; new="$(awk -v n="$newest" '$1 > n' "$ledger" | grep -c .)"
if [[ "$records" -eq 0 ]]; then echo "Ledger intact: no records yet" >&2; exit 0; fi
echo "Ledger intact: $records records, $new without a checkpoint before this run" >&2
[[ "$new" -eq 0 ]] || tail -n 1 "$ledger"
FAKE
cat > "$CURL" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; echo "$*" >> "$d/curl_argv"; cat > /dev/null; printf 200
FAKE
chmod +x "$DOCKER" "$CURL"
new_key() { ssh-keygen -q -t ed25519 -N '' -C '' -f "$1"; echo "agent-ops-ledger namespaces=\"agent-ops-ledger\" $(cat "$1.pub")" > "$1.signers"; }
new_key "$KEY"; new_key "$T/keys/other"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; echo "  rc=${rc:-} out=${out:-}"; fi; }
run() { out="$("$@" 2>&1)"; rc=$?; }
hash_of() { printf '%s' "$1" | sha256sum | cut -c1-64; }
records() { local db="$1" n; shift; : > "$T/db/$db"; for n in "$@"; do echo "$n $(hash_of "$db $n")" >> "$T/db/$db"; done; }
is() { echo "$2" > "$T/db/$1.is"; }
file() { printf '%s/%s/record-%012d.txt' "$STORE" "$1" "$2"; }
reset() { # two estates with 3 and 14 records, and a database that is none
  rm -rf "${T:?}/repo/.state" "${T:?}/db" "${T:?}/calls" "${T:?}/curl_argv" "${T:?}/down" "${T:?}/environment"; mkdir "$T/db"
  records agent_ops 1 2 3; records agent_ops_plant $(seq 14); : > "$T/db/agent_ops_docs.other"
  echo "LEDGER_SIGNING_KEY=$KEY" > "$T/.env"
}
signed() { reset; "$CHECK" >/dev/null 2>&1; before="$(state)"; }
state() { [[ ! -e "$STORE" ]] || (cd "$STORE" && find . -type f -exec sha256sum {} + | sort -k 2); }
one_line() { [[ -n "$out" && "$out" != *$'\n'* ]]; }
no_temp() { [[ -z "$(ls -A "$T/tmp")" ]]; }
nothing_new() { [[ "$(state)" == "$before" ]] && no_temp; }
sign() { rm -f "$1.sig"; ssh-keygen -Y sign -q -f "$2" -n agent-ops-ledger "$1" </dev/null 2>/dev/null; }

# ---------------------------------------------------------------- signing
reset; run "$CHECK" --verify
check "--verify: all intact, nothing is written" '[[ $rc -eq 0 && "$out" == "agent_ops: Ledger intact: 3 records, 3 without a checkpoint before this run
agent_ops_plant: Ledger intact: 14 records, 14 without a checkpoint before this run" && ! -e "$T/repo/.state" ]] && no_temp'
run "$CHECK"
check "first run: one ledger checkpoint per estate" '[[ $rc -eq 0 && "$out" == "agent_ops: Ledger intact: 3 records, 3 without a checkpoint before this run
agent_ops: checkpoint of record 3 is signed
agent_ops_plant: Ledger intact: 14 records, 14 without a checkpoint before this run
agent_ops_plant: checkpoint of record 14 is signed" ]] && no_temp'
check "text and signature, nothing else" '[[ "$(cd "$STORE" && find . -type f | sort | tr "\n" " ")" == "./agent_ops/record-000000000003.txt ./agent_ops/record-000000000003.txt.sig ./agent_ops_plant/record-000000000014.txt ./agent_ops_plant/record-000000000014.txt.sig " ]]'
check "the five lines" '[[ "$(sed "s/^signed ....-..-..T..:..:..Z$/signed TIME/" "$(file agent_ops_plant 14)")" == "agent-ops ledger checkpoint v1
database agent_ops_plant
record 14
hash $(hash_of "agent_ops_plant 14")
signed TIME" ]]'
check "standard tools can check it" 'ssh-keygen -Y verify -f "$KEY.signers" -I agent-ops-ledger -n agent-ops-ledger -s "$(file agent_ops 3).sig" < "$(file agent_ops 3)" >/dev/null'
check "folders are private" '[[ "$(stat -c %a "$STORE" "$STORE"/* | sort -u)" == 700 ]]'
check "no key and no path of it for a container" '! grep -qF "$T/keys" "$T/environment" "$T/calls" && ! grep -q SIGNING_KEY "$T/environment" "$T/calls" "$HERE/../../compose.yaml"'
before="$(state)"; run "$CHECK"
check "second run without new records: no new file" '[[ $rc -eq 0 && "$out" == *"3 records, 0 without"* && "$out" != *"is signed"* ]] && nothing_new'
check "the container got number and hash" '[[ "$(cat "$T/stdin.agent_ops_plant")" == "14 $(hash_of "agent_ops_plant 14")" ]]'
records agent_ops_plant $(seq 16); run "$CHECK" --verify
check "--verify with a new record: nothing is written" '[[ $rc -eq 0 && "$out" == *"16 records, 2 without"* ]] && nothing_new'
run "$CHECK"
check "a new record: one more, the old ones are the same" '[[ $rc -eq 0 && "$out" == *"agent_ops_plant: checkpoint of record 16 is signed" && $(state | wc -l) -eq 6 ]] && [[ "$(state | grep -v 000000000016)" == "$before" ]]'
run "$CHECK"
check "all of them are compared" '[[ $rc -eq 0 && "$(cut -d" " -f1 "$T/stdin.agent_ops_plant" | tr "\n" " ")" == "14 16 " ]]'
reset; : > "$T/db/agent_ops"; run "$CHECK"
check "an empty ledger is intact and not signed" '[[ $rc -eq 0 && "$out" == *"agent_ops: Ledger intact: no records yet"* && ! -e "$STORE/agent_ops" && -e "$(file agent_ops_plant 14)" ]]'

# ---------------------------------------------------------------- a broken ledger, and what hides what
signed; records agent_ops 1 2; records agent_ops_plant $(seq 15); run "$CHECK"
check "broken in the first, intact in the last -> exit 1, the good one is signed" '[[ $rc -eq 1 && "$out" == *"agent_ops: record #3 of a signed checkpoint is gone"*"agent_ops: Ledger broken: 1 problems"*"agent_ops_plant: checkpoint of record 15 is signed" && $(ls "$STORE/agent_ops" | wc -l) -eq 2 ]]'
signed; is agent_ops 'echo "Error response from daemon: no such image" >&2; exit 1'; run "$CHECK"
check "Docker fails with exit 1 -> not checked, exit 2, its error is shown" '[[ $rc -eq 2 && "$out" == "agent_ops: Error response from daemon: no such image
agent_ops: the ledger could not be checked (exit 1)
agent_ops_plant: Ledger intact"* ]] && nothing_new'
records agent_ops_plant 1 2; run "$CHECK"
check "not checked in the first, broken in the last -> exit 1" '[[ $rc -eq 1 && "$out" == *"agent_ops: the ledger could not be checked (exit 1)"*"agent_ops_plant: Ledger broken"* ]] && nothing_new'
signed; records agent_ops 1; is agent_ops_plant 'echo "refusing: apply db/migrations/010_decision_ledger.sql" >&2; exit 2'; run "$CHECK"
check "broken in the first, an estate without the ledger -> exit 1, both named" '[[ $rc -eq 1 && "$out" == *"agent_ops: Ledger broken"*"agent_ops_plant: refusing: apply db/migrations/010_decision_ledger.sql"* ]] && nothing_new'
rm "$T/db/agent_ops_plant.is"; records agent_ops 1 2 3; is agent_ops_plant 'echo "refusing: apply 010" >&2; exit 2'; run "$CHECK"
check "an estate database without the ledger -> exit 2" '[[ $rc -eq 2 && "$out" == *"agent_ops_plant: refusing: apply 010"* ]]'
for code in 3 125 127 137; do
  signed; is agent_ops "echo 'Ledger broken: 1 problem' >&2; exit $code"; run "$CHECK"
  check "exit $code is never broken" '[[ $rc -eq 2 && "$out" == *"agent_ops: the ledger could not be checked (exit $code)"* ]] && nothing_new'
done

# ---------------------------------------------------------------- the answer of the container is data
H="$(hash_of x)"
strange() { # $1 = what, $2 = output of the container
  signed; printf '%s' "$2" > "$T/answer"
  is agent_ops 'echo "Ledger intact: 4 records, 1 without a checkpoint before this run" >&2; cat "$d/answer"; exit 0'; run "$CHECK"
  check "$1 is not signed" '[[ $rc -eq 2 && "$out" == *"agent_ops: strange answer of the container"* ]] && nothing_new'
}
strange "a number without a hash" $'4\n'
strange "two lines" "4 $H"$'\n'"5 $H"$'\n'
strange "a short hash" "4 ${H:1}"$'\n'
strange "a path" "../../x $H"$'\n'
strange "a line without an end" "4 $H"
strange "zeros in front" "04 $H"$'\n'
strange "13 digits" "4000000000000 $H"$'\n'
strange "an empty line" $'\n'
strange "the number of the newest one" "3 $H"$'\n'
strange "a lower number" "2 $H"$'\n'
signed; is agent_ops 'exit 0'; run "$CHECK"
check "exit 0 without a word is not intact" '[[ $rc -eq 2 && "$out" == *"agent_ops: strange answer"* ]] && nothing_new'

# ---------------------------------------------------------------- bad ledger checkpoints
bad() { # $1 = what, $2 = file; there is a new record in both estates
  local bad_name="$2"
  run "$CHECK"
  check "$1 -> a fault, nothing signed there, the other estate is" '[[ $rc -eq 1 && "$out" == *"agent_ops: checkpoint $bad_name has no valid signature"* && "$out" == *"agent_ops: Ledger intact"* && "$out" != *"agent_ops: checkpoint of"* && ! -e "$(file agent_ops 4)" && "$out" == *"agent_ops_plant: checkpoint of record 15 is signed" ]]'
}
more() { signed; records agent_ops 1 2 3 4; records agent_ops_plant $(seq 15); F="$(file agent_ops 3)"; N="${F##*/}"; }
more; sed -i 's/^signed 2/signed 1/' "$F"; bad "content edited" "$N"
more; rm "$F.sig"; bad "signature missing" "$N"
more; : > "$F.sig"; bad "signature empty" "$N"
more; sign "$F" "$T/keys/other"; bad "signed with another key" "$N"
more; rm "$F.sig"; ssh-keygen -Y sign -q -f "$KEY" -n file "$F" </dev/null 2>/dev/null; bad "signed for another purpose" "$N"
more; cp "$(file agent_ops_plant 14)" "$(file agent_ops 14)"; cp "$(file agent_ops_plant 14).sig" "$(file agent_ops 14).sig"; bad "copied from another database" record-000000000014.txt
more; cp "$F" "$(file agent_ops 2)"; cp "$F.sig" "$(file agent_ops 2).sig"; bad "copied to another number" record-000000000002.txt
more; echo more >> "$F"; sign "$F" "$KEY"; bad "a sixth line, with a good signature" "$N"
more; sed -i 's/^record 3/record 03/' "$F"; sign "$F" "$KEY"; bad "a number with a zero, with a good signature" "$N"
more; head -c 5000 /dev/zero > "$F"; bad "a big file" "$N"
more; cp "$F" "$STORE/agent_ops/record-3.txt"; cp "$F.sig" "$STORE/agent_ops/record-3.txt.sig"; bad "another file name" record-3.txt
more; rm "$F"; mkdir "$F"; bad "a folder" "$N"
more; cp "$F" "$T/a"; rm "$F.sig"; records agent_ops 1 2; is agent_ops 'echo "no daemon" >&2; exit 1'; run "$CHECK"
check "a bad ledger checkpoint is broken, also if Docker fails" '[[ $rc -eq 1 && "$out" == *"has no valid signature"*"agent_ops: the ledger could not be checked"* ]] && cmp -s "$F" "$T/a"'

# ---------------------------------------------------------------- a run that broke off
signed; records agent_ops 1 2 3 4; F="$(file agent_ops 4)"
echo half > "$F.partial"; echo half > "$F.partial.sig"; echo half > "$F.sig"; run "$CHECK"
check "a signature without its text and .partial files do not block the next run" '[[ $rc -eq 0 && "$out" == *"agent_ops: checkpoint of record 4 is signed"* && $(ls "$STORE/agent_ops" | wc -l) -eq 4 ]]'
run "$CHECK" --verify
check "and the result is valid" '[[ $rc -eq 0 && "$out" == *"4 records, 0 without"* ]]'
signed; records agent_ops 1 2 3 4; echo half > "$(file agent_ops 9).partial"; run "$CHECK"
check "an old .partial of another number goes too" '[[ $rc -eq 0 && $(ls "$STORE/agent_ops" | wc -l) -eq 4 ]]'
real="$(command -v ssh-keygen)"
printf '#!/usr/bin/env bash\ncase " $* " in *" sign "*partial*) exit 0 ;; esac\nexec "%s" "$@"\n' "$real" > "$T/bin/ssh-keygen"; chmod +x "$T/bin/ssh-keygen"
signed; records agent_ops 1 2 3 4; run env PATH="$T/bin:$PATH" "$CHECK"
check "ssh-keygen says 0 and signs nothing -> exit 2, no file" '[[ $rc -eq 2 && "$out" == *"agent_ops: the checkpoint of record 4 could not be written and signed"* ]] && nothing_new'
sed -i 's/ exit 0 ;;/ echo junk > "${!#}.sig"; exit 0 ;;/' "$T/bin/ssh-keygen"
signed; records agent_ops 1 2 3 4; run env PATH="$T/bin:$PATH" "$CHECK"
check "ssh-keygen says 0 and writes a wrong signature -> exit 2, no file" '[[ $rc -eq 2 && "$out" == *"could not be written and signed"* ]] && nothing_new'
signed; records agent_ops 1 2 3 4; exec 7<"$STORE"; flock -n 7; run "$CHECK"; exec 7<&-
check "another run is writing -> exit 2, no file" '[[ $rc -eq 2 && "$out" == *"could not be written"* ]] && nothing_new'
signed; records agent_ops 1 2 3 4; is agent_ops 'kill -TERM "$PPID"; sleep 1; exit 0'; "$CHECK" >/dev/null 2>&1; rc=$?; sleep 1
check "a killed run is not 0 and leaves nothing" '[[ $rc -ne 0 && $rc -ne 1 ]] && nothing_new'

# ---------------------------------------------------------------- which databases
signed; rm "$T/db/agent_ops"; run "$CHECK"
check "a database with ledger checkpoints that is gone -> exit 2, the other one is checked" '[[ $rc -eq 2 && "$out" == "agent_ops: it has ledger checkpoints, but the database is gone
agent_ops_plant: Ledger intact"* ]] && nothing_new'
signed; mv "$T/db/agent_ops" "$T/db/agent_ops.other"; is agent_ops 'echo "refusing: no table" >&2; exit 2'; run "$CHECK"
check "a dropped table -> exit 2" '[[ $rc -eq 2 && "$out" == *"agent_ops: refusing: no table"* ]]'
signed; : > "$T/db/agent_ops"; run "$CHECK"
check "a database created again and empty -> exit 1" '[[ $rc -eq 1 && "$out" == *"agent_ops: record #3 of a signed checkpoint is gone"* ]]'
reset; rm "$T/db/agent_ops" "$T/db/agent_ops_plant"; run "$CHECK"
check "no estate at all -> one line, exit 2" '[[ $rc -eq 2 && "$out" == "ledger-check: no estate database found" ]]'
reset; touch "$T/down"; run "$CHECK"
check "no list of databases -> one line, exit 2" '[[ $rc -eq 2 && "$out" == "ledger-check: the list of databases could not be read: service postgres is not running" ]] && no_temp'
reset; is agent_ops broken-list; run "$CHECK"
check "one database can not be asked -> exit 2, the other one is signed" '[[ $rc -eq 2 && "$out" == *"agent_ops: the database could not be read: psql: error: no way in"*"agent_ops_plant: checkpoint of record 14 is signed"* ]]'
signed; : > "$T/db/My-Data.other"; mkdir "$STORE/2027-01-12 moved" "$STORE/.x"; rm "$T/calls"; run "$CHECK"
check "names that backup.sh refuses -> one line each, exit 2, never used" '[[ $rc -eq 2 && "$out" == *"ledger-check: the database \"My-Data\" can'"'"'t be checked"* && "$out" == *"folder of ledger checkpoints \"2027-01-12 moved\""* && "$out" == *"agent_ops: Ledger intact"* ]] && ! grep -q "My-Data\|moved" "$T/calls"'

# ---------------------------------------------------------------- the key
key_fault() { # $1 = what, $2 = text; with and without --verify
  local option
  for option in "" --verify; do
    rm -f "${T:?}/calls"; run "$CHECK" $option
    check "$1 $option -> one line, exit 2, no database asked, no path" '[[ $rc -eq 2 && "$out" == "ledger-check: "*"'"$2"'"* && "$out" != *"$T"* && ! -e "$T/calls" ]] && one_line && nothing_new'
  done
}
signed; : > "$T/.env"; key_fault "no key" "LEDGER_SIGNING_KEY is empty"
for value in keys/ledger "$T/key s/ledger" "\"$T/key s/l\"" "$T/it's" "$T/keys/ledger # mine"; do
  signed; echo "LEDGER_SIGNING_KEY=$value" > "$T/.env"; key_fault "$value" "must be an absolute path"
done
signed; echo "LEDGER_SIGNING_KEY=$T/keys/none" > "$T/.env"; key_fault "key missing" "the signing key is missing"
for mode in 644 640 604; do signed; chmod "$mode" "$KEY"; key_fault "mode $mode" "readable for others"; done; chmod 600 "$KEY"
use() { signed; echo "LEDGER_SIGNING_KEY=$1" > "$T/.env"; }
ssh-keygen -q -t ed25519 -N secret -C '' -f "$T/keys/pass"; cp "$KEY.signers" "$T/keys/pass.signers"; use "$T/keys/pass"; key_fault "a passphrase" "has a passphrase"
ssh-keygen -q -t ecdsa -N '' -C '' -f "$T/keys/ecdsa"; use "$T/keys/ecdsa"; key_fault "another kind of key" "not an Ed25519 key"
cp "$KEY" "$T/keys/alone"; use "$T/keys/alone"; key_fault ".signers missing" ".signers beside the signing key) is missing"
: > "$T/keys/alone.signers"; key_fault ".signers empty" ".signers beside the signing key) is missing, empty"
cp "$T/keys/other.signers" "$T/keys/alone.signers"; key_fault ".signers with another key" "does not have the public key"
signed; echo "LEDGER_SIGNING_KEY=\"$KEY\" " > "$T/.env"; run "$CHECK"
check "quotes around the path are fine" '[[ $rc -eq 0 ]]'
signed; run "$CHECK" --help; check "an unknown option -> exit 2" '[[ $rc -eq 2 && "$out" == *usage:* ]]'
# change of the key: the new public key is added, the old one stays
cat "$KEY.signers" >> "$T/keys/other.signers"; use "$T/keys/other"; records agent_ops 1 2 3 4; run "$CHECK"
check "after a change of the key the old ones stay valid" '[[ $rc -eq 0 && "$out" == *"agent_ops: checkpoint of record 4 is signed"* ]]'
run "$CHECK"; check "and both are compared" '[[ $rc -eq 0 && $(wc -l < "$T/stdin.agent_ops") -eq 2 ]]'

# ---------------------------------------------------------------- the job
job_env() { printf 'AGENT_OPS_SCHEDULE=on\nTELEGRAM_BOT_TOKEN=1:T\nTELEGRAM_CHAT_ID=42\nLEDGER_SIGNING_KEY=%s\n' "$1" > "$T/.env"; }
reset; job_env ""
for force in "" --force; do
  run "$JOB" ledger-daily $force
  check "no key: ledger-daily $force is skipped" '[[ $rc -eq 0 && "$out" == *"job=ledger-daily result=skipped reason=not-configured" && ! -e "$T/calls" ]] && one_line'
done
job_env "$KEY"; echo AGENT_OPS_SCHEDULE=off >> "$T/.env"; run "$JOB" ledger-daily
check "the kill switch stops it" '[[ $rc -eq 0 && "$out" == *"reason=AGENT_OPS_SCHEDULE=off" && ! -e "$T/calls" ]]'
run "$JOB" ledger-daily --force
check "--force signs, no message" '[[ $rc -eq 0 && "$out" == *"result=ok exit=0"* && -e "$(file agent_ops 3)" && ! -e "$T/curl_argv" ]]'
message() { sed -n 's/^.*--data-urlencode text=//p' "$T/curl_argv"; }
quiet() { ! grep -qE "agent_ops|plant|$T|record|#[0-9]|[0-9a-f]{64}" <<<"$(message)" && ! grep -qF "$T/keys" <<<"$out" "$T/jobs.log"; }
job_env "$KEY"; records agent_ops 1 2; run "$JOB" ledger-daily
check "exit 1: its own text" '[[ $rc -eq 1 && "$out" == *"alert=sent http=200"* && "$(message)" == "⚠️ agent-ops: the decision ledger on $(hostname) is broken. An old risk decision or its proof was changed. Run ops/ledger-check.sh --verify and read docs/cve-triage/ledger.md" ]] && quiet'
rm "$T/curl_argv"; job_env "$T/keys/none"; run "$JOB" ledger-daily
check "exit 2: its own text" '[[ $rc -eq 2 && "$(message)" == "⚠️ agent-ops: the decision ledger on $(hostname) could not be checked. Run ops/ledger-check.sh --verify" ]] && quiet'
rm "$T/curl_argv"; job_env "$KEY"; mv "$CHECK" "$T/moved"; run "$JOB" ledger-daily; mv "$T/moved" "$CHECK"
check "any other exit code: the general text" '[[ $rc -eq 127 && "$(message)" == "⚠️ agent-ops job ledger-daily failed on $(hostname) (exit 127, "* ]]'
check "the timer runs every day at 05:30, before the backup" 'grep -qxF "OnCalendar=*-*-* 05:30:00 Europe/Berlin" "$HERE/../systemd/agent-ops-ledger-daily.timer" && grep -qF "ops/ledger-check.sh" "$HERE/../install-timers.sh"'

echo "ledger-check: passed $pass, failed $fail"
[[ $fail -eq 0 ]]
