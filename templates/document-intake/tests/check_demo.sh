#!/usr/bin/env bash
# The real demo from start to end, as a visitor sees it, then real use with a made-up key and an empty inbox, which
# makes no call. Needs Docker, curl, python3 and a free port 4030. Deletes the data of the demo at the end, and refuses
# to start where there is data of real use. CI runs it on a copy of this folder in a path with a space:
#   tests/check_demo.sh [path to intake.sh]
set -euo pipefail
INTAKE="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/intake.sh}"
HERE="$(dirname "$INTAKE")"
SITE="http://127.0.0.1:4030"
REAL=document-intake-real
for path in .env .intake/real.env inbox; do
  [[ ! -e "$HERE/$path" ]] || { echo "$HERE/$path is there. This check needs a folder without real use." >&2; exit 1; }
done
if docker volume inspect "${REAL}_data" >/dev/null 2>&1; then
  echo "There is data of real use on this computer. This check would delete it, so it stops." >&2
  exit 1
fi
W="$(mktemp -d)"
# No command of intake.sh deletes the data of real use, so this check removes what it has made itself
clean_up() {
  docker compose --project-name "$REAL" --project-directory "$HERE" --file "$HERE/compose.yaml" \
    --file "$HERE/compose.real.yaml" down --volumes >/dev/null 2>&1 || true
  rm -f "$HERE/.env" "$HERE/.intake/real.env" "$HERE/inbox/a.pdf"
  rmdir "$HERE/inbox" 2>/dev/null || true
  rm -rf "${W:?}"
}
trap clean_up EXIT
cd "$W" # the script has to work from any folder

fail() {
  echo "FAILED: $1" >&2
  exit 1
}
ok() { echo "ok: $1"; }
# status <expected> <what> <curl arguments>: the body goes to $W/body
status() {
  local expected="$1" what="$2" got
  shift 2
  got="$(curl -sS -o body -w '%{http_code}' "$@")" || fail "$what: no answer"
  [[ "$got" == "$expected" ]] || fail "$what: status $got instead of $expected"
  ok "$what: $expected"
}
has() { grep -qF -- "$2" "$1" || { cat "$1" >&2; fail "$3: \"$2\" is missing"; }; }
hidden() { sed -n "s/.*name=\"$1\" value=\"\([^\"]*\)\".*/\1/p" body | head -n 1; }
link_of() { sed -n 's/^ *\(http:[^ ]*\)$/\1/p' "$1"; }
sign_in() { # $1 = link
  rm -f jar
  status 200 "the link shows a form" -c jar "$1"
  has body "value=\"${1#*code=}\"" "code form"
  [[ ! -s jar ]] || ! grep -q intake_session jar || fail "opening the link started a session"
  status 303 "sign in" -c jar -H "Origin: $SITE" --data-urlencode "code=${1#*code=}" "$SITE/code"
}
# decide <expected status> <proposal> <verdict> <reason> [curl arguments]
decide() {
  local expected="$1" id="$2" verdict="$3" reason="$4"
  shift 4
  status 200 "proposal $id" -b jar "$SITE/proposal/$id"
  status "$expected" "$verdict proposal $id" -b jar "$@" --data-urlencode "token=$(hidden token)" \
    --data-urlencode "hash=$(hidden hash)" --data-urlencode "verdict=$verdict" \
    --data-urlencode "reason=$reason" "$SITE/proposal/$id/decision"
}

# The steps as they are stored with the answers. Not the labels: a recorded answer may give another step
expected_steps() {
  python3 - "$HERE/packs/change_request" <<'PY'
import hashlib, json, pathlib, sys

pack = pathlib.Path(sys.argv[1])
rows = {}
for name in ("answers.jsonl", "answers-by-hand.jsonl"):
    for line in (pack / name).read_text("utf-8").split("\n"):
        if line.strip():
            row = json.loads(line)
            rows[row["document"]] = row["step"]
for number, path in enumerate(sorted((pack / "documents").iterdir()), 1):
    step = rows[hashlib.sha256(path.read_bytes()).hexdigest()]
    print(f"  {path.name}: proposal {number}, next step {step}")
PY
}

# A key in the shell must change nothing
export ANTHROPIC_API_KEY=made-up-key-of-the-shell
"$INTAKE" demo | tee first
link="$(link_of first)"
[[ -n "$link" ]] || fail "no link"
expected_steps >steps
[[ "$(wc -l <steps)" -eq 16 ]] || fail "16 documents expected"
grep "next step" first | diff steps - || fail "the steps are not those of the stored answers"
has first "c13.txt: proposal 13, next step by_hand" "demo"
ok "16 documents, each with the step of its stored answer"
# One proposal to approve and one to reject
approved="$(sed -n 's/.*proposal \([0-9]*\), next step schedule$/\1/p' first | head -n 1)"
rejected="$(sed -n 's/.*proposal \([0-9]*\), next step ask$/\1/p' first | head -n 1)"
[[ -n "$approved" && -n "$rejected" ]] || fail "nothing to approve or to reject"

status 401 "no session" "$SITE/"
if grep -q "c01" body; then fail "data without a session"; fi
status 400 "another host" -H "Host: example.org" "$link"
status 403 "sign in from another website" -H "Origin: http://example.org" --data-urlencode "code=${link#*code=}" "$SITE/code"
sign_in "$link"

status 200 "list" -b jar "$SITE/"
has body "written by hand, not by a model" "list"
has body "Waiting for a decision (16)" "list"
status 404 "no download before the approval" -b jar "$SITE/proposal/$approved/draft"
decide 403 "$approved" approve "" -H "Origin: http://example.org"
decide 303 "$approved" approve ""
decide 409 "$rejected" reject ""
decide 303 "$rejected" reject "The rollback plan is missing"
status 200 "download" -b jar "$SITE/proposal/$approved/draft"
cp body draft

# c13: written by hand with an invented end, so the guard rejects it. The page says so and hides the answer
status 200 "c13" -b jar "$SITE/proposal/13"
has body "The guard rejected the answer: end: time is not in its quote" "c13"
has body "Made on purpose" "c13"
if grep -q "14:00" body; then fail "the page shows the rejected answer"; fi
decide 409 13 approve ""
decide 303 13 take_over ""
status 200 "c13 after the decision" -b jar "$SITE/proposal/13"
has body "Taken over" "c13"

"$INTAKE" audit "$approved" >audit1
"$INTAKE" audit "$rejected" >audit2
has audit1 "approve by Demo reviewer" "audit 1"
has audit1 "released 20" "audit 1"
has audit1 "matches the stored content" "audit 1"
has audit2 "reject by Demo reviewer" "audit 2"
has audit2 "reason: The rollback plan is missing" "audit 2"
has audit2 "Please give a reason when you reject." "audit 2: the refused decision"
# the download is the draft in the audit, line by line
sed -n '/^Draft$/,/^Decision$/s/^  | \{0,1\}//p' audit1 >audit_draft
diff audit_draft draft || fail "the download differs from the stored draft"
ok "audit shows both decisions, and the download is the stored draft"

"$INTAKE" report | tee report
has report "Report of the demo" "report"
has report "Documents: 16" "report"
has report "  approve: 1" "report"
has report "  take_over: 1" "report"
has report "  open: 13" "report"
if grep -qF '$' report; then fail "the report of the demo shows an amount"; fi
ok "report"

"$INTAKE" down
if curl -sS -o /dev/null "$SITE/code" 2>/dev/null; then fail "the page still answers after down"; fi
"$INTAKE" audit "$approved" >audit1_again
diff audit1 audit1_again || fail "down changed the data"
ok "down stops the page and keeps the data"

"$INTAKE" demo | tee second
new_link="$(link_of second)"
[[ -n "$new_link" && "$new_link" != "$link" ]] || fail "a second demo needs a new link"
if grep -q "next step" second; then fail "a document was read twice"; fi
status 401 "the old code" --data-urlencode "code=${link#*code=}" "$SITE/code"
sign_in "$new_link"
status 200 "list after the second demo" -b jar "$SITE/"
has body "Waiting for a decision (13)" "second demo"
has body "Decided (3)" "second demo"
"$INTAKE" audit "$approved" >audit1_again
diff audit1 audit1_again || fail "a second demo changed the data"
ok "a second demo keeps everything"

# ---------------------------------------------------------------- eval, without a key and without a trace
docker volume ls --quiet | sort >volumes
docker network ls --format '{{.Name}}' | sort >networks
"$INTAKE" eval | tee eval
has eval "rules (16 documents)" "eval"
has eval "stored answers (16 documents)" "eval"
has eval "pass mark: not judged, it needs 3 repetitions of the real model" "eval"
"$INTAKE" eval --seen | tee eval_seen
has eval_seen "stored answers (24 documents)" "eval --seen"
if "$INTAKE" eval --unseen >eval_unseen 2>&1; then fail "eval --unseen without an unseen set"; fi
has eval_unseen "the pack change_request has no unseen documents" "eval --unseen"
if grep -q "documents)" eval_unseen; then fail "eval --unseen scored something"; fi
docker volume ls --quiet | sort | diff volumes - || fail "eval has left a volume"
docker network ls --format '{{.Name}}' | sort | diff networks - || fail "eval has left a network"
status 200 "the page of the demo after eval" -b jar "$SITE/"
ok "eval leaves nothing behind"

# ---------------------------------------------------------------- real use, with a made-up key and an empty inbox
if "$INTAKE" run >run 2>&1; then fail "run without .env"; fi
has run "Missing in" "run without .env"
[[ "$(wc -l <run)" -eq 1 && ! -e "$HERE/inbox" ]] || fail "run without .env has to end with one line and start nothing"
ok "run without a key"
printf 'ANTHROPIC_API_KEY=made-up-key-of-the-file\nREVIEWER_NAME=Kim Muster\n' >"$HERE/.env"
if "$INTAKE" run >run 2>&1; then fail "run next to the page of the demo"; fi
has run "Stop it first: ./intake.sh down" "run next to the page of the demo"
"$INTAKE" down
"$INTAKE" run | tee run
has run "No new document, so nothing is sent to the model provider." "run"
sign_in "$(link_of run)"
status 200 "the page of real use" -b jar "$SITE/"
has body "Real use: answers come from a model and can be wrong. Made-up documents only." "real use"
has body "Waiting for a decision (0)" "real use"
if "$INTAKE" demo >demo_next 2>&1; then fail "demo next to the page of real use"; fi
has demo_next "Stop it first: ./intake.sh down --real" "demo next to the page of real use"
"$INTAKE" report --real | tee report
has report "Report of real use" "report --real"
has report "Documents: 0" "report --real"
has report "Cost per completed document: unknown:" "report --real"

# The key and the way out are for the reader only. `compose run` shows what a container gets
real() {
  # shellcheck disable=SC2016
  ANTHROPIC_API_KEY=made-up-key-of-the-file docker compose --project-name "$REAL" --project-directory "$HERE" \
    --file "$HERE/compose.yaml" --file "$HERE/compose.real.yaml" --env-file "$HERE/.intake/real.env" "$@"
}
real run --rm --no-deps -T worker env >worker_env </dev/null 2>/dev/null
has worker_env "ANTHROPIC_API_KEY=made-up-key-of-the-file" "the reader has the key"
real run --rm --no-deps -T history env >history_env </dev/null 2>/dev/null
real exec -T review env >review_env </dev/null
if grep -l "made-up-key" history_env review_env; then fail "the key is in another container"; fi
has history_env "INTAKE_MODE=real" "history"
networks_of() { # $1 = service: what the container is connected to
  real run --rm --no-deps -T "$1" python -c 'import os; print(len(os.listdir("/sys/class/net")) - 1)' </dev/null 2>/dev/null
}
[[ "$(networks_of worker)" == 2 ]] || fail "the reader needs two networks"
[[ "$(networks_of history)" == 1 ]] || fail "history may have the internal network only"
real logs >logs 2>&1 </dev/null
if grep -q "made-up-key" logs; then fail "the key is in a log"; fi
if grep -rq "made-up-key" "$HERE/.intake"; then fail "the key is in .intake"; fi
ok "key and way out"

# A file that only this user can read, refused by the rules of the folder, so there is still no call
(umask 077 && printf 'x' >"$HERE/inbox/a.pdf")
"$INTAKE" run >run
has run "a.pdf: refused, not a .txt or .md file" "the inbox is read"
if "$INTAKE" reset --real --yes >refused 2>&1; then fail "reset --real"; fi
has refused "reset is for the demo only" "reset --real"
docker volume inspect "${REAL}_data" >/dev/null || fail "reset --real deleted data"
"$INTAKE" down --real
"$INTAKE" review --real >review
sign_in "$(link_of review)"
status 200 "the page of real use after down" -b jar "$SITE/"
has body "a.pdf" "the data of real use stays"
"$INTAKE" down --real
"$INTAKE" audit "$approved" >audit1_again
diff audit1 audit1_again || fail "real use changed the demo"
ok "real use and demo keep their own data"

"$INTAKE" reset --yes
docker volume inspect "${REAL}_data" >/dev/null || fail "reset of the demo deleted the data of real use"
if "$INTAKE" audit 1 >gone 2>&1; then fail "there is data after reset"; fi
has gone "There is no demo yet" "reset"
"$INTAKE" demo >third
grep "next step" third | diff steps - || fail "demo after reset"
"$INTAKE" reset --yes
echo "The demo works."
