#!/usr/bin/env bash
# Offline tests for ops/evidence-pack.sh and `ops/ledger-check.sh --list` (a stand-in for docker, a real ssh-keygen with
# throwaway keys, a copy of ops/ in a temp folder). Called by test_run_job.sh in CI.
#   bash ops/tests/test_evidence_pack.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "${T:?}"' EXIT
mkdir -p "$T/repo/ops" "$T/tmp" "$T/keys" "$T/bin"
cp "$HERE"/../*.sh "$T/repo/ops/"
CHECK="$T/repo/ops/ledger-check.sh"; PACK="$T/repo/ops/evidence-pack.sh"
STORE="$T/repo/.state/ledger-checkpoints"; KEY="$T/keys/ledger"; OUT="$T/repo/.state/evidence-packs"
unset CVE_DB POSTGRES_DB
export AGENT_OPS_ENV_FILE="$T/.env" TMPDIR="$T/tmp" DOCKER="$T/docker"
# Plays both commands of cve_triage.evidence. $T/pack.is and $T/render.is have bash code for another behaviour
cat > "$DOCKER" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")"; echo "${CVE_DB:-} $*" >> "$d/calls"; env >> "$d/environment"
case "$*" in
  "compose --progress quiet run --rm -T cve-triage python -m cve_triage.evidence pack "*)
    cat > "$d/stdin"
    if [[ -e "$d/pack.is" ]]; then . "$d/pack.is"; fi
    printf '{\n  "1_head": {\n    "at": "2027-02-01T12:00:00Z",\n    "cve_id": "PRIVATE"\n  }\n}\n' ;;
  "compose --progress quiet run --rm -T --no-deps cve-triage python -m cve_triage.evidence render")
    sum="$(sha256sum)"
    if [[ -e "$d/render.is" ]]; then . "$d/render.is"; fi
    printf '# Evidence pack PRIVATE\n\nSHA-256 of the JSON this was made from: %s\n' "${sum%% *}" ;;
  *) echo "unknown call" >&2; exit 9 ;;
esac
FAKE
chmod +x "$DOCKER"
new_key() { ssh-keygen -q -t ed25519 -N '' -C '' -f "$1"; echo "agent-ops-ledger namespaces=\"agent-ops-ledger\" $(cat "$1.pub")" > "$1.signers"; }
new_key "$KEY"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; echo "  rc=${rc:-} out=${out:-} err=${err:-}"; fi; }
run() { "$@" > "$T/out" 2> "$T/err"; rc=$?; out="$(cat "$T/out")"; err="$(cat "$T/err")"; }
hash_of() { printf '%s' "$1" | sha256sum | cut -c1-64; }
file() { printf '%s/%s/record-%012d.txt' "$STORE" "$1" "$2"; }
signed() { # $1 = database, $2 = number: as ledger-check.sh writes it
  local f; f="$(file "$1" "$2")"; mkdir -p "${f%/*}"
  printf 'agent-ops ledger checkpoint v1\ndatabase %s\nrecord %s\nhash %s\nsigned 2027-01-12T04:30:07Z\n' "$1" "$2" "$(hash_of "$1 $2")" > "$f"
  ssh-keygen -Y sign -q -f "$KEY" -n agent-ops-ledger "$f" </dev/null 2>/dev/null
}
reset() { # two good ledger checkpoints of the plant, one of another database
  rm -rf "${T:?}/repo/.state" "${T:?}/calls" "${T:?}/environment" "${T:?}/stdin" "${T:?}/pack.is" "${T:?}/render.is" "${T:?}/elsewhere"
  printf 'LEDGER_SIGNING_KEY=%s\nPOSTGRES_DB=main_db\nCVE_DB="agent_ops_plant"\n' "$KEY" > "$T/.env"
  signed agent_ops_plant 3; signed agent_ops_plant 14; signed main_db 5
}
state() { (cd "$T/repo" && find . -exec stat -c '%n %a %Y' {} + | sort; find . -type f -exec sha256sum {} + 2>/dev/null | sort); }
no_temp() { [[ -z "$(ls -A "$T/tmp")" ]]; }
one_line() { [[ -n "$err" && "$err" != *$'\n'* ]]; }
no_secret() { ! grep -qF "$T/keys" "$T/out" "$T/err"; }
LINE_3="3 $(hash_of "agent_ops_plant 3")"; LINE_14="14 $(hash_of "agent_ops_plant 14")"

# ---------------------------------------------------------------- ledger-check.sh --list
list() { before="$(state)"; run "$CHECK" --list "${1-agent_ops_plant}"; }
untouched() { [[ "$(state)" == "$before" && ! -e "$T/calls" ]] && no_temp && no_secret; }
reset; list
check "--list: valid, in the order of the numbers, nothing else" '[[ $rc -eq 0 && "$out" == "signatures valid
$LINE_3
$LINE_14" && -z "$err" ]] && untouched'
list agent_ops_bank
check "--list: a database without ledger checkpoints" '[[ $rc -eq 0 && "$out" == "signatures valid" && -z "$err" ]] && untouched'
rm -rf "${STORE:?}"; list
check "--list: no ledger checkpoints at all, no folder is made" '[[ $rc -eq 0 && "$out" == "signatures valid" && ! -e "$STORE" ]] && untouched'
reset; sed -i 's/^signed 2027/signed 2026/' "$(file agent_ops_plant 14)"; list
check "--list: one is broken -> exit 1, the good one is still there, the fault is on stderr" '[[ $rc -eq 1 && "$out" == "signatures broken
$LINE_3" && "$err" == "agent_ops_plant: checkpoint record-000000000014.txt has no valid signature" ]] && untouched'
list main_db
check "--list: a fault of another database does not count" '[[ $rc -eq 0 && "$out" == "signatures valid"* ]] && untouched'
reset; rm "${STORE:?}/agent_ops_plant/record-000000000003.txt.sig"; list
check "--list: a signature is missing -> broken" '[[ $rc -eq 1 && "$out" == "signatures broken
$LINE_14" ]] && untouched'
reset; echo half > "$(file agent_ops_plant 20).partial"; echo half > "$(file agent_ops_plant 20).sig"; list
check "--list: what a broken off run has left stays and does not count" '[[ $rc -eq 0 && "$out" == "signatures valid
$LINE_3
$LINE_14" ]] && untouched'
for value in "" '""'; do
  reset; echo "LEDGER_SIGNING_KEY=$value" > "$T/.env"; list
  check "--list: no key [$value] -> exit 3, no output" '[[ $rc -eq 3 && -z "$out" ]] && one_line && untouched'
done
reset; echo "LEDGER_SIGNING_KEY=$T/keys/none" > "$T/.env"; list
check "--list: key missing -> exit 2, no output" '[[ $rc -eq 2 && -z "$out" && "$err" == "ledger-check: the signing key is missing" ]] && untouched'
reset; rm -rf "${STORE:?}"; : > "$STORE"; list
check "--list: the folder is none -> exit 2, not an empty list" '[[ $rc -eq 2 && -z "$out" ]] && one_line && untouched'
if [[ $EUID -ne 0 ]]; then
  reset; chmod 000 "$(file agent_ops_plant 3)"; list
  check "--list: one can not be read -> exit 2, no output" '[[ $rc -eq 2 && -z "$out" && "$err" == *"could not be read" ]]'
  reset; chmod 000 "$STORE/agent_ops_plant"; list 2>/dev/null; chmod 700 "$STORE/agent_ops_plant"
  check "--list: the folder can not be read -> exit 2, no output" '[[ $rc -eq 2 && -z "$out" ]] && one_line'
fi
reset
for name in "../keys" "My-Data" "" "a b"; do
  list "$name"
  check "--list: the name [$name] is refused" '[[ $rc -eq 2 && -z "$out" ]] && one_line && untouched'
done
run "$CHECK" --list; check "--list without a name -> usage" '[[ $rc -eq 2 && "$err" == *usage:* ]]'
run "$CHECK" --verify agent_ops; check "--verify with a name -> usage" '[[ $rc -eq 2 && "$err" == *usage:* ]]'

# ---------------------------------------------------------------- evidence-pack.sh: the normal case
NAME=evidence-CVE-2027-0001-fw-ot-01-20270201T120000Z
FINDING=(CVE-2027-0001 fw-ot-01)
nothing() { [[ -z "$(ls -A "$OUT" 2>/dev/null)" ]] && no_temp && no_secret && ! grep -q PRIVATE "$T/out" "$T/err"; }
reset; run "$PACK" "${FINDING[@]}" --at 2027-02-01T12:00:00Z
check "both files, and one line that says where" '[[ $rc -eq 0 && -z "$err" && "$out" == "evidence-pack: written to $OUT/$NAME.json and $NAME.md" && "$(ls -A "$OUT")" == "$NAME.json
$NAME.md" ]] && no_temp'
check "private" '[[ "$(stat -c %a "$OUT" "$OUT"/* | tr "\n" " ")" == "700 600 600 " ]]'
check "the Markdown names the hash of the JSON" 'grep -qF "$(sha256sum < "$OUT/$NAME.json" | cut -c1-64)" "$OUT/$NAME.md"'
check "pack gets finding, time and database; render needs none" '[[ "$(cat "$T/calls")" == "agent_ops_plant compose --progress quiet run --rm -T cve-triage python -m cve_triage.evidence pack CVE-2027-0001 fw-ot-01 --at=2027-02-01T12:00:00Z --checkpoints -
agent_ops_plant compose --progress quiet run --rm -T --no-deps cve-triage python -m cve_triage.evidence render" ]]'
check "the container gets what the host found out" '[[ "$(cat "$T/stdin")" == "signatures valid
$LINE_3
$LINE_14" ]]'
check "no key and no path of it for a container, and none in the files" '! grep -qF "$T/keys" "$T/environment" "$T/calls" "$T/stdin" "$OUT"/* && ! grep -q SIGNING_KEY "$T/environment" "$T/calls"'
before="$(state)"; run "$PACK" "${FINDING[@]}"
check "the same time again -> exit 2, the old files stay" '[[ $rc -eq 2 && "$err" == "evidence-pack: $NAME.json exists already, nothing is written" && "$(state)" == "$before" ]] && no_temp'
rm "${OUT:?}/${NAME:?}.json"; run "$PACK" "${FINDING[@]}"
check "only the Markdown is there -> exit 2, no JSON" '[[ $rc -eq 2 && "$err" == *"$NAME.md exists already"* && "$(ls -A "$OUT")" == "$NAME.md" ]]'
rm "${OUT:?}/${NAME:?}.md"; ln -s "$T/nowhere" "$OUT/$NAME.md"; run "$PACK" "${FINDING[@]}"
check "a link without a target -> exit 2" '[[ $rc -eq 2 && "$(ls -A "$OUT")" == "$NAME.md" && ! -e "$T/nowhere" ]]'
reset; mkdir -m 755 "$T/elsewhere"; (cd "$T" && "$PACK" "${FINDING[@]}" --out elsewhere > "$T/out" 2> "$T/err"); rc=$?
check "--out: from where the user is, an existing folder keeps its rights" '[[ $rc -eq 0 && -e "$T/elsewhere/$NAME.json" && "$(stat -c %a "$T/elsewhere")" == 755 && "$(stat -c %a "$T/elsewhere/$NAME.md")" == 600 && ! -e "$OUT" ]]'
run "$PACK" "${FINDING[@]}"
check "both folders have the same files" 'cmp -s "$OUT/$NAME.json" "$T/elsewhere/$NAME.json" && cmp -s "$OUT/$NAME.md" "$T/elsewhere/$NAME.md"'

# ---------------------------------------------------------------- which database, as Compose resolves it
db_is() { [[ $rc -eq 0 && "$used" == "$1" ]]; }
with() { rm -rf "${OUT:?}" "${T:?}/calls"; run env "$@" "$PACK" "${FINDING[@]}"; used="$(head -n 1 "$T/calls" 2>/dev/null | cut -d" " -f1)"; }
with CVE_DB=from_shell; check "CVE_DB of the shell wins" 'db_is from_shell'
with CVE_DB=; check "empty in the shell -> POSTGRES_DB" 'db_is main_db'
check "and its ledger checkpoints" '[[ "$(cat "$T/stdin")" == "signatures valid
5 $(hash_of "main_db 5")" ]]'
with CVE_DB= POSTGRES_DB=main_shell; check "POSTGRES_DB of the shell" 'db_is main_shell'
echo "LEDGER_SIGNING_KEY=$KEY" > "$T/.env"; with A=b; check "nothing set -> agent_ops" 'db_is agent_ops'
with CVE_DB=../x; check "a strange name -> exit 2, nothing is asked" '[[ $rc -eq 2 && ! -e "$T/calls" ]] && one_line && nothing'

# ---------------------------------------------------------------- the signatures
reset; : > "$T/.env"; run "$PACK" "${FINDING[@]}"
check "no key: written, silent, not checked" '[[ $rc -eq 0 && -z "$err" && ! -s "$T/stdin" && -e "$OUT/$NAME.md" ]] && ! grep -q -- --checkpoints "$T/calls"'
reset; echo "LEDGER_SIGNING_KEY=$T/keys/none" > "$T/.env"; run "$PACK" "${FINDING[@]}"
check "the key is missing: written, one line" '[[ $rc -eq 0 && "$err" == "evidence-pack: the signatures are not checked: ledger-check: the signing key is missing" && -e "$OUT/$NAME.md" ]] && no_secret && ! grep -q -- --checkpoints "$T/calls"'
reset; echo x >> "$(file agent_ops_plant 14)"; run "$PACK" "${FINDING[@]}"
check "a broken signature: written, one line, the container knows it" '[[ $rc -eq 0 && "$(head -n 1 "$T/stdin")" == "signatures broken" && $(wc -l < "$T/stdin") -eq 2 && "$err" == *"has no valid signature" && -e "$OUT/$NAME.md" ]] && one_line'

# ---------------------------------------------------------------- what goes wrong
reset
for finding in "../../x fw-ot-01" "CVE-2027-0001/.. fw-ot-01" "cve-2027-0001 fw-ot-01" "CVE-2027-0001 ../fw" "CVE-2027-0001 -fw" "CVE-2027-0001 fw;ls"; do
  read -r c h <<< "$finding"; run "$PACK" "$c" "$h"
  check "strange id [$finding] -> exit 2, nothing is asked" '[[ $rc -eq 2 && ! -e "$T/calls" ]] && one_line && nothing'
done
run "$PACK" CVE-2027-0001 $'fw\nx'; check "a line feed in the id" '[[ $rc -eq 2 && ! -e "$T/calls" ]] && one_line'
for args in "" "CVE-2027-0001" "CVE-2027-0001 fw-ot-01 --at" "CVE-2027-0001 fw-ot-01 --no x" "CVE-2027-0001 fw-ot-01 more"; do
  run "$PACK" $args; check "wrong call [$args] -> usage" '[[ $rc -eq 2 && "$err" == "evidence-pack: usage: "* && ! -e "$T/calls" ]] && one_line'
done
fails() { # $1 = what, $2 = behaviour of pack, $3 = of render, $4 = exit code, $5 = text
  reset; [[ -z "$2" ]] || echo "$2" > "$T/pack.is"; [[ -z "$3" ]] || echo "$3" > "$T/render.is"
  run "$PACK" "${FINDING[@]}"; want="$4" words="$5"
  check "$1" '[[ $rc -eq $want && -z "$out" && "$err" == *"$words"* ]] && one_line && nothing'
}
fails "unknown pair -> exit 1" 'echo "Unknown pair" >&2; exit 1' "" 1 "unknown pair: CVE-2027-0001 on fw-ot-01"
fails "Docker fails with 1 -> exit 2" 'echo "Error response from daemon: no such image" >&2; exit 1' "" 2 "no such image"
fails "1 with other words about a pair -> exit 2" 'echo "Error: Unknown pair of options" >&2; exit 1' "" 2 "could not be read (exit 1)"
fails "the program could not read -> exit 2, its own line" 'echo "warning from Compose" >&2; echo "refusing: apply 008" >&2; exit 2' "" 2 "(exit 2): refusing: apply 008"
fails "no output" 'exit 0' "" 2 "strange answer"
fails "killed after half of it" 'echo "    \"at\": \"2027-02-01T12:00:00Z\""; exit 137' "" 2 "exit 137"
fails "a strange time" 'echo "    \"at\": \"../../x\","; exit 0' "" 2 "strange answer"
fails "two times" 'echo "    \"at\": \"2027-02-01T12:00:00Z\","' "" 2 "strange answer"
fails "render fails -> no JSON either" "" 'echo "refusing: no" >&2; exit 2' 2 "the Markdown could not be made: refusing: no"
fails "render for another JSON" "" 'sum="0000 x"' 2 "does not name the hash"
reset; printf '#!/usr/bin/env bash\ncase "$*" in *.md) exit 1 ;; esac\nexec %s "$@"\n' "$(command -v ln)" > "$T/bin/ln"; chmod +x "$T/bin/ln"
run env PATH="$T/bin:$PATH" "$PACK" "${FINDING[@]}"
check "the second file fails -> the first one goes" '[[ $rc -eq 2 ]] && one_line && nothing'
reset; printf '#!/usr/bin/env bash\necho theirs > "${@: -1}"\nexit 1\n' > "$T/bin/ln"
run env PATH="$T/bin:$PATH" "$PACK" "${FINDING[@]}"
check "another run was faster -> its file stays" '[[ $rc -eq 2 && "$(ls -A "$OUT")" == "$NAME.json" && "$(cat "$OUT/$NAME.json")" == theirs ]]'
reset; : > "$OUT"; run "$PACK" "${FINDING[@]}"
check "the folder is a file -> exit 2" '[[ $rc -eq 2 && "$err" == *"the folder for the files"* ]] && one_line && no_temp'
reset; echo 'kill -TERM "$PPID"; sleep 1' > "$T/render.is"; run "$PACK" "${FINDING[@]}"
check "a killed run leaves nothing" '[[ $rc -ne 0 && $rc -ne 1 ]] && nothing'
check ".state/ stays out of git" 'grep -qxF ".state/" "$HERE/../../.gitignore"'

echo "evidence-pack: passed $pass, failed $fail"
[[ $fail -eq 0 ]]
