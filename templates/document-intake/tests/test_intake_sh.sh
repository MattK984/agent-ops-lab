#!/usr/bin/env bash
# Tests of intake.sh with a fake `docker`: commands, messages, exit codes. pytest runs it, and CI once more
# in the image bash:3.2 (the version of macOS):
#   bash tests/test_intake_sh.sh
set -uo pipefail
SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "${T:?}"' EXIT
mkdir -p "$T/a path/intake" "$T/bin" "$T/elsewhere" "$T/no docker"
# Another port than the real one, so a page that runs on this computer does not disturb the tests
PORT=40399
sed "s/^PORT=4030$/PORT=$PORT/" "$SOURCE/intake.sh" >"$T/a path/intake/intake.sh"
: >"$T/a path/intake/compose.yaml"
: >"$T/a path/intake/compose.real.yaml"
export FAKE="$T/fake" # what the fake remembers: calls, and for each project volume, running database and page
cat >"$T/bin/docker" <<'DOCKER'
#!/usr/bin/env bash
echo "$*" >>"$FAKE.calls"
env | grep -E '^(COMPOSE_|INTAKE_|ANTHROPIC_|LANGSMITH_|LANGCHAIN_|REVIEWER_NAME)' >>"$FAKE.env"
[[ -z "${FAIL_ON:-}" || "$*" != *"$FAIL_ON"* ]] || { echo "${FAIL_TEXT:-it broke}" >&2; exit 1; }
project=""
case "$*" in *document-intake-demo*) project=demo ;; *document-intake-real*) project=real ;; esac
case "$*" in
  "volume inspect "*) [[ -e "$FAKE.volume-$project" ]] ;;
  "ps --quiet --filter "*) [[ ! -e "$FAKE.page-$project" ]] || echo 5678 ;;
  *" ps "*) [[ ! -e "$FAKE.running-$project" ]] || echo 1234 ;;
  *" up -d --wait database") touch "$FAKE.volume-$project" "$FAKE.running-$project" ;;
  *" --wait review") touch "$FAKE.page-$project" ;;
  *" down --volumes") rm -f "$FAKE.volume-$project" "$FAKE.running-$project" "$FAKE.page-$project" ;;
  *" down") rm -f "$FAKE.running-$project" "$FAKE.page-$project" ;;
  *" run "*intake.worker)
    if [[ "$project" == real ]]; then
      echo "intake: 1 new document will be sent"
      # the script has to show the first line while the worker still runs
      if [[ -n "${SEEN:-}" ]]; then
        for _ in 1 2 3 4 5 6 7 8 9 10; do grep -q "1 new document" "$SEEN" && break; sleep 0.2; done
        if grep -q "1 new document" "$SEEN"; then echo "intake: seen in time"; fi
      fi
      if [[ -n "${STOP:-}" ]]; then echo "error: $STOP" >&2; exit 1; fi
      echo "intake: my.txt: proposal 1, next step ask"
    else
      echo "intake: c01.txt: proposal 1, next step schedule"
    fi
    ;;
  *" run "*"history python -m intake.audit "*) for last in "$@"; do :; done; echo "Proposal $last" ;;
  *" run "*"history python -m intake.report") echo "Report of $project" ;;
  *" run "*"python -m intake.evaluate"*)
    echo "rules (16 documents)"
    echo "pass mark: missed"
    if [[ "$*" == *--record ]]; then
      echo 'record: {"answer": "a \n b  c\\"}'
      [[ -z "${CUT:-}" ]] || { echo "error: it stopped" >&2; exit 1; }
      echo 'record: {"answer": "ü"}'
      [[ -n "${NO_WRONG:-}" ]] || echo 'wrong answer: {"case": "c\n1  x\\"}'
      [[ -n "${NOT_RECORDED:-}" ]] || echo recorded
      [[ -z "${CUT_LATE:-}" ]] || { echo "error: it stopped late" >&2; exit 1; }
      echo "wrong answers recorded"
    fi
    echo "the last line"
    ;;
  *" exec -T review "*) echo "the-code" ;;
esac
DOCKER
# In the CI image the tests run as root. The script has to see a normal user, unless a test wants root
cat >"$T/bin/id" <<'ID'
#!/usr/bin/env bash
case "$1" in -u) echo "${AS_USER:-1234}" ;; -g) echo 567 ;; esac
ID
chmod +x "$T/bin/docker" "$T/bin/id"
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

for args in "" "nonsense" "demo x" "audit" "audit x" "audit 1 2" "audit -1" "reset --no" "down now" \
  "demo --real" "run --real" "run x" "audit --real" "audit 1 --real --real" "report x" "review --yes" \
  "eval --unseen --unseen" "eval --seen --seen" "eval --seen --unseen" "eval --unseen --seen" \
  "eval --seen --model --unseen" "eval --seen --model --record --seen" "eval --seen x" "eval --seen --real" "eval --unseen x" "eval --unseen --real" "eval --real" "eval x" "eval --model x" "--real"; do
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
check "demo prints the link" '[[ $rc -eq 0 && "$out" == *"http://127.0.0.1:$PORT/code?code=the-code"* ]]'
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

FAIL_ON="wait review" FAIL_TEXT="Bind for 127.0.0.1:$PORT failed: port is already allocated" run demo
check "used port" '[[ $rc -eq 1 && "$out" == *"Port $PORT is used by another program."* ]]'
FAIL_ON="intake.worker" FAIL_TEXT="error: no connection to the database" run demo
check "a failed step says why" '[[ $rc -eq 1 && "$out" == *"Failed: reading the documents. no connection to the database" ]]'
FAIL_ON="build worker" run demo
check "a failed step without a reason" '[[ $rc -eq 1 && "$out" == *"it broke"*"Failed: building the image."* ]]'
FAIL_ON="intake.audit" FAIL_TEXT="error: there is no proposal 9" run audit 9
check "unknown proposal" '[[ $rc -eq 1 && "$out" == "there is no proposal 9" ]]'

run down
check "down keeps the volume" '[[ $rc -eq 0 && -e "$FAKE.volume-demo" ]] && ! called "--volumes"'
run audit 1
check "audit after down stops the database again" '[[ $rc -eq 0 && "$out" == "Proposal 1" ]] && called " down" && ! called "--volumes"'

run reset
check "reset asks first" '[[ $rc -eq 1 && "$out" == *"Nothing was deleted." && -e "$FAKE.volume-demo" ]] && ! called " down"'
rc=0
out="$(echo yes | PATH="$T/bin:$PATH" "$BASH" "$SCRIPT" reset 2>&1)" || rc=$?
check "reset after yes" '[[ $rc -eq 0 && ! -e "$FAKE.volume-demo" ]]'
check "reset keeps the passwords" '[[ -f "$STATE/demo.env" ]]'

run demo
rm "$STATE/demo.env"
run demo
check "passwords missing, data there" '[[ $rc -eq 1 && "$out" == *"./intake.sh reset"* && ! -e "$STATE/demo.env" ]]'
run reset --yes
check "reset works without the passwords" '[[ $rc -eq 0 && ! -e "$FAKE.volume-demo" ]] && called "--env-file /dev/null down --volumes"'

# ---------------------------------------------------------------- settings of real use

ENV_FILE="$T/a path/intake/.env"
REAL_BASE="compose --project-name document-intake-real --project-directory $T/a path/intake --file $T/a path/intake/compose.yaml --file $T/a path/intake/compose.real.yaml --env-file"
nothing_started() { [[ ! -e "$FAKE.calls" && ! -e "$STATE/real.env" && ! -e "$T/a path/intake/inbox" ]]; }
export ANTHROPIC_API_KEY=key-of-the-shell REVIEWER_NAME="Shell Name" LANGSMITH_API_KEY=trace-of-the-shell

run run
check "run without .env" '[[ $rc -eq 1 && "$out" == "Missing in $ENV_FILE: ANTHROPIC_API_KEY and REVIEWER_NAME. "* && $(printf "%s\n" "$out" | wc -l) -eq 1 ]] && nothing_started'
cp "$SOURCE/.env.example" "$ENV_FILE"
run run
check "run with the example file as it is" '[[ $rc -eq 1 && "$out" == "Missing in "*"ANTHROPIC_API_KEY and REVIEWER_NAME. "* ]] && nothing_started'
echo "ANTHROPIC_API_KEY=key-of-the-file" >"$ENV_FILE"
run run
check "run without a name" '[[ $rc -eq 1 && "$out" == "Missing in $ENV_FILE: REVIEWER_NAME. "* ]] && nothing_started'
printf 'REVIEWER_NAME=Kim\nANTHROPIC_API_KEY=   # later\n' >"$ENV_FILE"
run run
check "run without a key" '[[ $rc -eq 1 && "$out" == "Missing in $ENV_FILE: ANTHROPIC_API_KEY. "* ]] && nothing_started'
run eval --model
check "eval --model without a key" '[[ $rc -eq 1 && "$out" == "Missing in $ENV_FILE: ANTHROPIC_API_KEY. "* ]] && nothing_started'

# What a file may contain, and what may not get through
{
  printf '\xef\xbb\xbfexport ANTHROPIC_API_KEY = "key-$of`the`file" # mine\r\n'
  printf "REVIEWER_NAME='Kim Müster'\n"
  printf '# INTAKE_MODEL=commented-out\n'
  printf 'INTAKE_MODEL=first\nINTAKE_MODEL=other-model   \n'
  printf 'INTAKE_PRICE_INPUT=1.5 # dollars\n'
  printf 'INTAKE_OWNER_PASSWORD=outside\nINTAKE_PACK=/other\nCOMPOSE_FILE=/other.yaml\nPATH=/nowhere\n'
  printf 'touch "%s/ran"\nLANGSMITH_ENDPOINT=$(touch "%s/ran")\n' "$T" "$T"
  printf 'INTAKE_PRICE_OUTPUT=7'
} >"$ENV_FILE"

echo "LANGSMITH_TRACING=True" >>"$ENV_FILE.more"
cat "$ENV_FILE.more" - <"$ENV_FILE" >"$ENV_FILE.both"
mv "$ENV_FILE" "$ENV_FILE.kept"
mv "$ENV_FILE.both" "$ENV_FILE"
run run
check "tracing needs its key" '[[ $rc -eq 1 && "$out" == "Missing in $ENV_FILE: LANGSMITH_API_KEY. "* ]] && nothing_started'
mv "$ENV_FILE.kept" "$ENV_FILE"
AS_USER=0 run run
check "not as root" '[[ $rc -eq 1 && "$out" == "Run this as a normal user, not as root"* ]] && nothing_started'

# ---------------------------------------------------------------- run

run demo # a demo next to real use; its page is still running
for c in run "review --real"; do
  mkdir -p "$STATE"
  [[ "$c" == run ]] || { touch "$STATE/real.env" "$FAKE.volume-real"; }
  # shellcheck disable=SC2086
  run $c
  check "$c while the page of the demo runs" '[[ $rc -eq 1 && "$out" == "The page of the demo is running, and both use port $PORT. Stop it first: ./intake.sh down" ]] && ! called " run " && ! called build && ! called " up "'
done
rm -f "$FAKE.page-demo" "$STATE/real.env" "$FAKE.volume-real"
before="$(cat "$STATE/demo.env")"

: >"$T/seen"
export SEEN="$T/seen"
rm -f "$FAKE.calls" "$FAKE.env"
rc=0
PATH="$T/bin:$PATH" "$BASH" "$SCRIPT" run >"$T/seen" 2>&1 </dev/null || rc=$?
out="$(cat "$T/seen")"
unset SEEN
check "run prints the link" '[[ $rc -eq 0 && "$out" == *"http://127.0.0.1:$PORT/code?code=the-code"*"./intake.sh down --real"* ]]'
check "the lines appear while the worker runs" '[[ "$out" == *"  1 new document will be sent"*"  seen in time"*"  my.txt: proposal 1, next step ask"* ]]'
check "run says where the files belong" '[[ "$out" == *"from $T/a path/intake/inbox. Use made-up documents only."* ]]'
check "the inbox is there, for this user only" '[[ "$(ls -ld "$T/a path/intake/inbox" | cut -c1-10)" == "drwx------" ]]'
order="$(grep -oE "build worker|wait database|-T setup|intake.worker|wait review|exec -T review" "$FAKE.calls" | tr "\n" ",")"
check "order of the steps of run" '[[ "$order" == "build worker,wait database,-T setup,intake.worker,wait review,exec -T review," ]]'
check "every call of run names project and files" '! grep "^compose" "$FAKE.calls" | grep -v "^compose version" | grep -qvF -- "$REAL_BASE $STATE/real.env"'
check "the documents are read as this user" 'called "run --rm --no-deps -T --user 1234:567 worker python -m intake.worker"'
check "three other passwords" '[[ "$(cat "$STATE/demo.env" "$STATE/real.env" | grep -oE "=[0-9a-f]{48}$" | sort -u | wc -l)" -eq 6 && "$before" == "$(cat "$STATE/demo.env")" ]]'
check "file mode 600 of the passwords" '[[ "$(ls -l "$STATE/real.env" | cut -c1-10)" == "-rw-------" ]]'
check "the settings of the file, not of the shell" 'grep -qxF "ANTHROPIC_API_KEY=key-\$of\`the\`file" "$FAKE.env" && grep -qxF "REVIEWER_NAME=Kim Müster" "$FAKE.env" && grep -qxF "INTAKE_MODEL=other-model" "$FAKE.env" && ! grep -q "shell" "$FAKE.env"'
check "nothing else from the file" '! grep -qE "PASSWORD|INTAKE_PACK|COMPOSE_|outside|first" "$FAKE.env" && [[ ! -e "$T/ran" ]]'
check "no value on a command line, in the output or in the log" '! grep -qF "key-" "$FAKE.calls" && [[ "$out" != *"key-"* ]] && ! grep -rqF "key-" "$STATE"'

run run
check "a second run while its own page runs" '[[ $rc -eq 0 ]] && called "--force-recreate --wait review"'
for c in demo review; do
  run "$c"
  check "$c while the page of real use runs" '[[ $rc -eq 1 && "$out" == "The page of real use is running, and both use port $PORT. Stop it first: ./intake.sh down --real" ]] && ! called " run " && ! called " up "'
done

STOP="The run stopped at b.txt: no connection. See what is stored with ./intake.sh review --real." run run
check "a stop says why, after the lines before it" '[[ $rc -eq 1 && "$out" == *"  1 new document will be sent"*"Failed: reading the documents. The run stopped at b.txt: no connection. See what is stored with ./intake.sh review --real." ]] && ! called "wait review"'
check "the reason is one line" '[[ "$(printf "%s\n" "$out" | tail -n 1)" == "Failed: reading the documents. The run stopped"* ]]'

# ---------------------------------------------------------------- the other commands with --real

run review --real
check "review --real" '[[ $rc -eq 0 && "$out" == *"code?code=the-code"* ]] && ! called intake.worker && grep -qxF "REVIEWER_NAME=Kim Müster" "$FAKE.env" && ! grep -q "ANTHROPIC" "$FAKE.env"'
for c in "audit 7 --real" "audit --real 7"; do
  # shellcheck disable=SC2086
  run $c
  check "$c" '[[ $rc -eq 0 && "$out" == "Proposal 7" ]] && called "$REAL_BASE $STATE/real.env run --rm --no-deps -T history python -m intake.audit 7" && ! grep -q "ANTHROPIC" "$FAKE.env"'
done
run report --real
check "report --real" '[[ $rc -eq 0 && "$out" == "Report of real" ]] && grep -qxF "INTAKE_PRICE_INPUT=1.5" "$FAKE.env" && grep -qxF "INTAKE_PRICE_OUTPUT=7" "$FAKE.env" && ! grep -q "ANTHROPIC" "$FAKE.env"'
FAIL_ON="intake.report" FAIL_TEXT="No module named intake.report" run report --real
check "report with an older image" '[[ $rc -eq 1 && "$out" == "The image is of an older version. Run ./intake.sh run first." ]]'

for c in "reset --real" "reset --real --yes" "reset --yes --real"; do
  # shellcheck disable=SC2086
  run $c
  check "$c refuses" '[[ $rc -eq 2 && "$out" == "reset is for the demo only"* && ! -e "$FAKE.calls" && -e "$FAKE.volume-real" && -e "$STATE/real.env" ]]'
done
run down --real
check "down --real" '[[ $rc -eq 0 && -e "$FAKE.volume-real" && "$out" == "Stopped. The data stays, ./intake.sh run goes on with it." ]] && ! called "--volumes" && ! called "document-intake-demo"'
rm -f "$FAKE.volume-demo"
run demo
check "the demo passes on no key, neither from the shell nor from .env" '[[ $rc -eq 0 ]] && ! grep -qE "ANTHROPIC|LANGSMITH|key-|INTAKE_" "$FAKE.env" && grep -qxF "REVIEWER_NAME=Shell Name" "$FAKE.env"'
check "the demo does not touch real use" '! grep "^compose" "$FAKE.calls" | grep -qF "real"'
run report
check "report of the demo" '[[ $rc -eq 0 && "$out" == "Report of demo" ]] && ! grep -q "INTAKE_" "$FAKE.env"'
run reset --yes
check "reset of the demo keeps real use" '[[ $rc -eq 0 && ! -e "$FAKE.volume-demo" && -e "$FAKE.volume-real" && -e "$STATE/real.env" ]] && ! called document-intake-real_data && ! called "document-intake-real "'
mv "$STATE/real.env" "$T/kept"
run run
check "passwords of real use missing, data there" '[[ $rc -eq 1 && "$out" == *"Put the file back." && "$out" != *reset* && ! -e "$STATE/real.env" ]]'
rm -f "$FAKE.volume-real"
for c in "review --real" "audit 1 --real" "report --real"; do
  # shellcheck disable=SC2086
  run $c
  check "$c before the first run" '[[ $rc -eq 1 && "$out" == "There is no data of real use yet. Run ./intake.sh run first." ]]'
done

# ---------------------------------------------------------------- eval

RECORDING="$STATE/recorded-answers.jsonl"
WRONG="$STATE/wrong-answers.jsonl"
no_file() { [[ ! -e "$RECORDING" && ! -e "$RECORDING.new" && ! -e "$WRONG" && ! -e "$WRONG.new" ]]; }
run eval
check "eval" '[[ $rc -eq 0 && "$out" == *"rules (16 documents)"*"the last line" ]] && called "-T eval python -m intake.evaluate"'
check "eval gets no key" '! grep -qE "ANTHROPIC|LANGSMITH" "$FAKE.env"'
check "eval has its own project and starts nothing else" '! grep "^compose" "$FAKE.calls" | grep -v "^compose version" | grep -qvE "document-intake-eval .* (build eval|run --rm --no-deps -T eval python .*)$"'
run eval --record
check "--record needs --model" '[[ $rc -eq 2 && "$out" == "--record needs --model"* && ! -e "$FAKE.calls" ]]'
run eval --model
check "eval --model" '[[ $rc -eq 0 && ! -e "$RECORDING" ]] && called "-T eval-model python -m intake.evaluate --model" && grep -qF "ANTHROPIC_API_KEY=key-" "$FAKE.env" && ! grep -q "shell\|REVIEWER_NAME=Kim" <(grep -v REVIEWER_NAME "$FAKE.env") && ! grep -qF "key-" "$FAKE.calls"'
CUT=yes run eval --model --record
check "a recording that is cut off leaves no file" '[[ $rc -eq 1 && "$out" == *"Failed: scoring the examples. it stopped" ]] && no_file'
CUT_LATE=yes run eval --model --record
check "neither file is written if the run stops between the two closing lines" '[[ $rc -eq 1 && "$out" == *"it stopped late" ]] && no_file'
NOT_RECORDED=yes run eval --model --record
check "the wrong answers are kept without a recording" '[[ $rc -eq 0 && ! -e "$RECORDING" && ! -e "$RECORDING.new" && -s "$WRONG" && "$out" == *"are in $WRONG."* && "$out" != *"$RECORDING"* ]]'
run eval --model --record
check "an existing file of wrong answers stops the run before anything is sent" '[[ $rc -eq 1 && "$out" == "There is a file of wrong answers already"*"$WRONG"* && ! -e "$FAKE.calls" && ! -e "$RECORDING" ]]'
rm "$WRONG"
NO_WRONG=yes run eval --model --record
check "no wrong answer gives an empty file" '[[ $rc -eq 0 && -e "$WRONG" && ! -s "$WRONG" && -s "$RECORDING" ]]'
rm "$WRONG" "$RECORDING"
run eval --model --record
check "the recording is written line by line as it came" '[[ $rc -eq 0 && "$(cat "$RECORDING")" == "$(printf "%s\n" "{\"answer\": \"a \\n b  c\\\\\"}" "{\"answer\": \"ü\"}")" && ! -e "$RECORDING.new" ]]'
check "the wrong answers are written as they came" '[[ "$(cat "$WRONG")" == "{\"case\": \"c\\n1  x\\\\\"}" && ! -e "$WRONG.new" ]]'
check "the wrong answers are for this user only" '[[ "$(ls -l "$WRONG" | cut -c1-10)" == "-rw-------" ]]'
check "the recording is for this user only" '[[ "$(ls -l "$RECORDING" | cut -c1-10)" == "-rw-------" ]]'
check "the output names the file, not its lines" '[[ "$out" == *"are in $RECORDING."*"the last line" && "$out" == *"are in $WRONG."* && "$out" != *"record: "* && "$out" != *"wrong answer: "* ]] && ! printf "%s\n" "$out" | grep -qxE "(wrong answers )?recorded"'
kept="$(cat "$RECORDING")"
run eval --model --record
check "a recording is never replaced" '[[ $rc -eq 1 && "$out" == "There is a recording already"* && ! -e "$FAKE.calls" && "$kept" == "$(cat "$RECORDING")" ]]'

for set in seen unseen; do
  OTHER="$STATE/recorded-answers-$set.jsonl"
  OTHER_WRONG="$STATE/wrong-answers-$set.jsonl"
  run eval --$set
  check "eval --$set" '[[ $rc -eq 0 && ! -e "$OTHER" ]] && called "-T eval python -m intake.evaluate --$set" && ! grep -qE "ANTHROPIC|LANGSMITH" "$FAKE.env"'
  run eval --$set --model
  check "eval --$set --model gets the key" '[[ $rc -eq 0 && ! -e "$OTHER" ]] && called "-T eval-model python -m intake.evaluate --$set --model" && grep -qF "ANTHROPIC_API_KEY=key-" "$FAKE.env"'
  run eval --$set --record
  check "eval --$set --record needs --model" '[[ $rc -eq 2 && "$out" == "--record needs --model"* && ! -e "$FAKE.calls" ]]'
  run eval --model --record --$set
  check "eval --$set has files of its own" '[[ $rc -eq 0 && "$out" == *"are in $OTHER."*"are in $OTHER_WRONG."* && -s "$OTHER" && -s "$OTHER_WRONG" && "$kept" == "$(cat "$RECORDING")" ]] && called "-T eval-model python -m intake.evaluate --$set --model --record" && grep -qF "ANTHROPIC_API_KEY=key-" "$FAKE.env"'
  run eval --$set --model --record
  check "the recording of --$set is never replaced either" '[[ $rc -eq 1 && "$out" == "There is a recording already"*"$OTHER"* && ! -e "$FAKE.calls" ]]'
  rm "$OTHER"
  run eval --$set --model --record
  check "the wrong answers of --$set are never replaced either" '[[ $rc -eq 1 && "$out" == "There is a file of wrong answers already"*"$OTHER_WRONG"* && ! -e "$FAKE.calls" ]]'
done
mv "$T/a path/intake/.env" "$T/env"
run eval --seen --model
check "eval --seen --model without a key" '[[ $rc -eq 1 && "$out" == "Missing in "*"ANTHROPIC_API_KEY"* && ! -e "$FAKE.calls" ]]'
mv "$T/env" "$T/a path/intake/.env"

echo "intake.sh: $passed passed, $failed failed (bash $BASH_VERSION)"
[[ $failed -eq 0 ]]
