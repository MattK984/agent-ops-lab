#!/usr/bin/env bash
# Tests of intake.sh with a fake `docker`: commands, messages, exit codes. pytest runs it, and CI once more
# in the image bash:3.2 (the version of macOS):
#   bash tests/test_intake_sh.sh
set -uo pipefail
SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "${T:?}"' EXIT
mkdir -p "$T/a path/intake" "$T/bin" "$T/elsewhere" "$T/no docker"
cp "$SOURCE/intake.sh" "$T/a path/intake/"
: >"$T/a path/intake/compose.yaml"
export FAKE="$T/fake" # what the fake remembers: calls, volume, running
cat >"$T/bin/docker" <<'DOCKER'
#!/usr/bin/env bash
echo "$*" >>"$FAKE.calls"
env | grep -E '^(COMPOSE_|INTAKE_)' >>"$FAKE.env"
[[ -z "${FAIL_ON:-}" || "$*" != *"$FAIL_ON"* ]] || { echo "${FAIL_TEXT:-it broke}" >&2; exit 1; }
case "$*" in
  "volume inspect "*) [[ -e "$FAKE.volume" ]] ;;
  *" ps "*) [[ ! -e "$FAKE.running" ]] || echo 1234 ;;
  *" up -d --wait database") touch "$FAKE.volume" "$FAKE.running" ;;
  *" down --volumes") rm -f "$FAKE.volume" "$FAKE.running" ;;
  *" down") rm -f "$FAKE.running" ;;
  *" run "*intake.worker) echo "intake: c01.txt: proposal 1, next step schedule" ;;
  *" run "*intake.audit*) for last in "$@"; do :; done; echo "Proposal $last" ;;
  *" exec -T review "*) echo "the-code" ;;
esac
DOCKER
chmod +x "$T/bin/docker"
SCRIPT="$T/a path/intake/intake.sh"
STATE="$T/a path/intake/.intake"
BASE="docker compose --project-name document-intake-demo --project-directory $T/a path/intake --file $T/a path/intake/compose.yaml --env-file"
cd "$T/elsewhere" || exit 1

passed=0 failed=0
check() {
  if eval "$2"; then passed=$((passed + 1)); else
    failed=$((failed + 1))
    echo "FAIL: $1"
    echo "  rc=$rc out=$out"
  fi
}
run() {
  rm -f "$FAKE.calls" "$FAKE.env"
  rc=0
  out="$(PATH="$T/bin:$PATH" "$BASH" "$SCRIPT" "$@" 2>&1 </dev/null)" || rc=$?
}
called() { grep -qF -- "$1" "$FAKE.calls" 2>/dev/null; }

for c in run report eval; do
  run "$c"
  check "$c comes later" '[[ $rc -eq 2 && "$out" == "$c comes with version 0.1" && ! -e "$FAKE.calls" ]]'
done
for args in "" "nonsense" "demo x" "audit" "audit x" "audit 1 2" "audit -1" "reset --no" "down now"; do
  # shellcheck disable=SC2086 # split on purpose
  run $args
  check "wrong use: $args" '[[ $rc -eq 2 && "$out" == usage:* && ! -e "$FAKE.calls" ]]'
done
run --help
check "help" '[[ $rc -eq 0 && "$out" == usage:* ]]'

for tool in bash dirname mkdir; do ln -s "$(command -v "$tool")" "$T/no docker/$tool"; done
rc=0
out="$(PATH="$T/no docker" "$BASH" "$SCRIPT" demo 2>&1)" || rc=$?
check "no Docker" '[[ $rc -eq 1 && "$out" == "Docker is missing."* && $(printf "%s\n" "$out" | wc -l) -eq 1 ]]'
FAIL_ON="compose version" run demo
check "no Compose" '[[ $rc -eq 1 && "$out" == "Docker Compose is missing."* ]]'
FAIL_ON="info" run demo
check "Docker is not running" '[[ $rc -eq 1 && "$out" == "Docker does not answer."* ]]'

for c in review "audit 1"; do
  # shellcheck disable=SC2086
  run $c
  check "$c before the first demo" '[[ $rc -eq 1 && "$out" == "There is no demo yet. Run ./intake.sh demo first." ]]'
done

export COMPOSE_PROJECT_NAME=other COMPOSE_FILE=/other.yaml INTAKE_OWNER_PASSWORD=outside
run demo
check "demo prints the link" '[[ $rc -eq 0 && "$out" == *"http://127.0.0.1:4030/code?code=the-code"* ]]'
check "demo shows what the worker did" '[[ "$out" == *"  c01.txt: proposal 1, next step schedule"* ]]'
check "project, folder and env file are given" 'grep -qF -- "${BASE#docker } $STATE/demo.env build worker" "$FAKE.calls"'
check "every Compose call names the project" '! grep "^compose" "$FAKE.calls" | grep -v "^compose version" | grep -qvF -- "--project-name document-intake-demo"'
check "nothing from outside gets through" '[[ ! -s "$FAKE.env" ]]'
order="$(grep -oE "build worker|wait database|-T setup|intake.worker|wait review|exec -T review" "$FAKE.calls" | tr "\n" ",")"
check "order of the steps" '[[ "$order" == "build worker,wait database,-T setup,"*"wait review,exec -T review," ]]'
check "the page always starts anew" 'called "--force-recreate --wait review"'
check "file mode 600" '[[ "$(ls -l "$STATE/demo.env" | cut -c1-10)" == "-rw-------" ]]'
check "three different passwords" '[[ "$(grep -oE "=[0-9a-f]{48}$" "$STATE/demo.env" | sort -u | wc -l)" -eq 3 ]]'
check "no password on a command line or in the output" '! grep -oE "[0-9a-f]{48}" "$STATE/demo.env" | grep -qFf - "$FAKE.calls" && [[ "$out" != *"$(grep -oE "[0-9a-f]{48}" "$STATE/demo.env" | head -n 1)"* ]]'
before="$(cat "$STATE/demo.env")"
run demo
check "a second demo keeps the passwords" '[[ $rc -eq 0 && "$before" == "$(cat "$STATE/demo.env")" ]]'
run review
check "review starts the page anew" '[[ $rc -eq 0 && "$out" == *"code?code=the-code"* ]] && called "--force-recreate --wait review" && ! called intake.worker'
run audit 7
check "audit" '[[ $rc -eq 0 && "$out" == "Proposal 7" ]] && ! called " down"'

FAIL_ON="wait review" FAIL_TEXT="Bind for 127.0.0.1:4030 failed: port is already allocated" run demo
check "used port" '[[ $rc -eq 1 && "$out" == *"Port 4030 is used by another program."* ]]'
FAIL_ON="intake.worker" FAIL_TEXT="error: no connection to the database" run demo
check "a failed step says why" '[[ $rc -eq 1 && "$out" == *"Failed: reading the documents. no connection to the database" ]]'
FAIL_ON="build worker" run demo
check "a failed step without a reason" '[[ $rc -eq 1 && "$out" == *"it broke"*"Failed: building the image."* ]]'
FAIL_ON="intake.audit" FAIL_TEXT="error: there is no proposal 9" run audit 9
check "unknown proposal" '[[ $rc -eq 1 && "$out" == "there is no proposal 9" ]]'

run down
check "down keeps the volume" '[[ $rc -eq 0 && -e "$FAKE.volume" ]] && ! called "--volumes"'
run audit 1
check "audit after down stops the database again" '[[ $rc -eq 0 && "$out" == "Proposal 1" ]] && called " down" && ! called "--volumes"'

run reset
check "reset asks first" '[[ $rc -eq 1 && "$out" == *"Nothing was deleted." && -e "$FAKE.volume" ]] && ! called " down"'
rc=0
out="$(echo yes | PATH="$T/bin:$PATH" "$BASH" "$SCRIPT" reset 2>&1)" || rc=$?
check "reset after yes" '[[ $rc -eq 0 && ! -e "$FAKE.volume" ]]'
check "reset keeps the passwords" '[[ -f "$STATE/demo.env" ]]'

run demo
rm "$STATE/demo.env"
run demo
check "passwords missing, data there" '[[ $rc -eq 1 && "$out" == *"./intake.sh reset"* && ! -e "$STATE/demo.env" ]]'
run reset --yes
check "reset works without the passwords" '[[ $rc -eq 0 && ! -e "$FAKE.volume" ]] && called "--env-file /dev/null down --volumes"'

echo "intake.sh: $passed passed, $failed failed (bash $BASH_VERSION)"
[[ $failed -eq 0 ]]
