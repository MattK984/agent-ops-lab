#!/usr/bin/env bash
# The real demo from start to end, as a visitor sees it. Needs Docker, curl and a free port 4030, and deletes
# the data of the demo at the end. CI runs it on a copy of this folder in a path with a space:
#   tests/check_demo.sh [path to intake.sh]
set -euo pipefail
INTAKE="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/intake.sh}"
SITE="http://127.0.0.1:4030"
W="$(mktemp -d)"
trap 'rm -rf "${W:?}"' EXIT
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

"$INTAKE" demo | tee first
link="$(link_of first)"
[[ -n "$link" ]] || fail "no link"
has first "c01.txt: proposal 1, next step schedule" "demo"
has first "c05.txt: proposal 2, next step ask" "demo"
has first "c08.txt: proposal 3, next step escalate" "demo"

status 401 "no session" "$SITE/"
if grep -q "c01" body; then fail "data without a session"; fi
status 400 "another host" -H "Host: example.org" "$link"
status 403 "sign in from another website" -H "Origin: http://example.org" --data-urlencode "code=${link#*code=}" "$SITE/code"
sign_in "$link"

status 200 "list" -b jar "$SITE/"
has body "written by hand, not by a model" "list"
status 404 "no download before the approval" -b jar "$SITE/proposal/1/draft"
decide 403 1 approve "" -H "Origin: http://example.org"
decide 303 1 approve ""
decide 409 2 reject ""
decide 303 2 reject "The rollback plan is missing"
status 200 "download" -b jar "$SITE/proposal/1/draft"
cp body draft

"$INTAKE" audit 1 >audit1
"$INTAKE" audit 2 >audit2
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

"$INTAKE" down
if curl -sS -o /dev/null "$SITE/code" 2>/dev/null; then fail "the page still answers after down"; fi
"$INTAKE" audit 1 >audit1_again
diff audit1 audit1_again || fail "down changed the data"
ok "down stops the page and keeps the data"

"$INTAKE" demo | tee second
new_link="$(link_of second)"
[[ -n "$new_link" && "$new_link" != "$link" ]] || fail "a second demo needs a new link"
if grep -q "next step" second; then fail "a document was read twice"; fi
status 401 "the old code" --data-urlencode "code=${link#*code=}" "$SITE/code"
sign_in "$new_link"
status 200 "list after the second demo" -b jar "$SITE/"
has body "Waiting for a decision (1)" "second demo"
has body "Decided (2)" "second demo"
"$INTAKE" audit 1 >audit1_again
diff audit1 audit1_again || fail "a second demo changed the data"
ok "a second demo keeps everything"

"$INTAKE" reset --yes
if "$INTAKE" audit 1 >gone 2>&1; then fail "there is data after reset"; fi
has gone "There is no demo yet" "reset"
"$INTAKE" demo >third
has third "c01.txt: proposal 1, next step schedule" "demo after reset"
"$INTAKE" reset --yes
echo "The demo works."
