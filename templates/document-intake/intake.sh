#!/usr/bin/env bash
# Document intake template: the one command. See README.md.
#
# The demo: stored answers, made-up documents, no key
#   ./intake.sh demo              start the demo and print the link of the review page
#   ./intake.sh reset             delete the data of the demo (asks first; --yes skips the question)
# Real use: the real model, your own made-up documents from inbox/. Needs a key and a name in .env
#   ./intake.sh run               read the new documents, start the page and print its link
# Both; with --real they mean real use, without it the demo
#   ./intake.sh review [--real]   start the page again and print a new link
#   ./intake.sh audit <id> [--real]   print the history of one proposal
#   ./intake.sh report [--real]   numbers, times and the cost per completed document
#   ./intake.sh down [--real]     stop everything, keep the data
# The labelled examples
#   ./intake.sh eval              score the stored answers. No key, no network
#   ./intake.sh eval --model [--record]   score the real model; --record keeps its first answers, and all wrong ones
#   ./intake.sh eval --seen ...       the same with the seen set: a regression check
#   ./intake.sh eval --unseen ...     the same with documents that were never used for a change, if there are any
#
# Needs Docker with Compose and nothing else. Runs with bash 3.2 (macOS), so: no associative arrays, no
# ${x,,}, no mapfile, and no empty array under `set -u`.
# Exit codes: 0 done, 1 something failed or is missing, 2 wrong use.
set -euo pipefail

PORT=4030

# No setting from outside may point this script at another project or change a password: `reset` deletes. And no
# key from outside may cause a call that costs money
for name in ${!COMPOSE_@} ${!INTAKE_@} ${!ANTHROPIC_@} ${!LANGSMITH_@} ${!LANGCHAIN_@}; do unset "$name"; done
unset name CDPATH

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="$HERE/.intake"
LOG="$STATE/last.log"
INBOX="$HERE/inbox"
SETTINGS_FILE="$HERE/.env"
RECORDING="$STATE/recorded-answers.jsonl"
WRONG="$STATE/wrong-answers.jsonl"
umask 077 # whatever is created here is for this user only

die() {
  echo "$1" >&2
  exit "${2:-1}"
}

usage() {
  echo "usage: ./intake.sh demo | run | review [--real] | audit <id> [--real] | report [--real] | down [--real] |"
  echo "                   eval [--seen | --unseen] [--model [--record]] | reset [--yes]"
}

# ---------------------------------------------------------------- demo, real use, eval

# Each has its own Compose project. Real use adds a second file: the way out, the key and the real time
set_mode() {
  MODE="$1"
  PROJECT="document-intake-$MODE"
  ENV_FILE="$STATE/$MODE.env"
  FLAG="" WHAT="the demo" START="./intake.sh demo"
  if [[ "$MODE" == real ]]; then FLAG=" --real" WHAT="real use" START="./intake.sh run"; fi
}

compose() {
  local env_file="$ENV_FILE" files
  [[ -f "$env_file" ]] || env_file=/dev/null
  files=(--file "$HERE/compose.yaml")
  if [[ "$MODE" == real ]]; then files+=(--file "$HERE/compose.real.yaml"); fi
  docker compose --project-name "$PROJECT" --project-directory "$HERE" "${files[@]}" --env-file "$env_file" "$@"
}

# ---------------------------------------------------------------- settings of real use

# Read from .env the settings named in $1, and nothing else. The file is never run as shell code, the shell's own
# values do not count, and no value is ever on a command line
load_settings() {
  local line name value
  local setting='^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*=(.*)$'
  local quoted='^("([^"]*)"|'"'([^']*)'"')'
  for name in $1; do unset "$name"; done
  [[ -e "$SETTINGS_FILE" ]] || return 0
  [[ -f "$SETTINGS_FILE" && -r "$SETTINGS_FILE" ]] || die "$SETTINGS_FILE can't be read."
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line#$'\xef\xbb\xbf'}" # some editors put this in front
    line="${line%$'\r'}"
    [[ "$line" =~ $setting ]] || continue
    name="${BASH_REMATCH[2]}" value="${BASH_REMATCH[3]}"
    case " $1 " in *" $name "*) ;; *) continue ;; esac
    value="${value#"${value%%[![:space:]]*}"}"
    if [[ "$value" =~ $quoted ]]; then
      value="${BASH_REMATCH[2]}${BASH_REMATCH[3]}"
    elif [[ "$value" == "#"* ]]; then
      value=""
    else
      value="${value%%[[:space:]]#*}"
    fi
    value="${value%"${value##*[![:space:]]}"}"
    printf -v "$name" '%s' "$value"
    export "${name?}"
  done <"$SETTINGS_FILE"
}

need_settings() {
  local name missing=""
  for name in "$@"; do
    [[ -n "${!name:-}" ]] || missing="${missing:+$missing and }$name"
  done
  [[ -z "$missing" ]] ||
    die "Missing in $SETTINGS_FILE: $missing. .env.example lists every setting. Nothing was started."
}

# ---------------------------------------------------------------- Docker

need_docker() {
  command -v docker >/dev/null 2>&1 || die "Docker is missing. Install it first: https://docs.docker.com/get-docker/"
  docker compose version >/dev/null 2>&1 || die "Docker Compose is missing. Install the Compose plugin of Docker."
  docker info >/dev/null 2>&1 || die "Docker does not answer. Start Docker and try again."
  mkdir -p "$STATE"
}

has_volume() { docker volume inspect "${PROJECT}_data" >/dev/null 2>&1; }

need_data() {
  [[ -f "$ENV_FILE" ]] && has_volume && return 0
  [[ "$MODE" == demo ]] || die "There is no data of real use yet. Run $START first."
  die "There is no demo yet. Run $START first."
}

page_runs() { # $1 = demo or real
  local found
  found="$(docker ps --quiet --filter "label=com.docker.compose.project=document-intake-$1" \
    --filter "label=com.docker.compose.service=review" 2>/dev/null </dev/null || true)"
  [[ -n "$found" ]]
}

# Both pages use the same port. Asked before anything is read: calls would be paid and no page would follow
need_port() {
  if [[ "$MODE" == demo ]] && page_runs real; then
    die "The page of real use is running, and both use port $PORT. Stop it first: ./intake.sh down --real"
  elif [[ "$MODE" == real ]] && page_runs demo; then
    die "The page of the demo is running, and both use port $PORT. Stop it first: ./intake.sh down"
  fi
  if page_runs "$MODE"; then return 0; fi # its own page, which starts anew
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then port_is_used; fi
}

port_is_used() { die "Port $PORT is used by another program. Stop that program and run the command again."; }

# Run one step and keep its output for the case that it fails. $1 = what it does, the rest = the command
step() {
  local what="$1" reason
  shift
  if "$@" >"$LOG" 2>&1 </dev/null; then return 0; fi
  if grep -qiE "port is already allocated|address already in use|ports are not available" "$LOG"; then
    port_is_used
  fi
  reason="$(own_error)"
  [[ -z "$reason" ]] || die "Failed: $what. $reason"
  tail -n 15 "$LOG" >&2
  die "Failed: $what. The whole output is in $LOG"
}

# Our programs write one line "error: ..."
own_error() { sed -n 's/^error: //p' "$LOG" | tail -n 1; }

random_password() {
  local value
  value="$(head -c 24 /dev/urandom | od -An -v -tx1 | tr -dc '0-9a-f')"
  [[ ${#value} -eq 48 ]] || die "Could not create a random password."
  printf '%s' "$value"
}

# Written completely or not at all
create_passwords() {
  local owner worker review
  owner="$(random_password)"
  worker="$(random_password)"
  review="$(random_password)"
  {
    echo "# Passwords of the database of $WHAT, created by intake.sh. Made for this computer only."
    echo "INTAKE_OWNER_PASSWORD=$owner"
    echo "INTAKE_WORKER_PASSWORD=$worker"
    echo "INTAKE_REVIEW_PASSWORD=$review"
  } >"$ENV_FILE.new"
  mv "$ENV_FILE.new" "$ENV_FILE"
}

need_passwords() {
  if [[ -f "$ENV_FILE" ]]; then return 0; fi
  if has_volume; then
    [[ "$MODE" == demo ]] ||
      die "The passwords in $ENV_FILE are missing, but the data of real use is there. Put the file back."
    die "The passwords in $ENV_FILE are missing, but the demo's data is there. Run ./intake.sh reset, then ./intake.sh demo."
  fi
  create_passwords
}

start_database() { step "starting the database" compose up -d --wait database; }

page_up() {
  compose up -d --no-deps --force-recreate --wait review ||
    { compose logs --no-log-prefix --tail 20 review; return 1; }
}

# A new start makes a new access code. The page puts it into its own temporary file system
start_page() {
  local code
  step "starting the page" page_up
  code="$(compose exec -T review cat /tmp/access-code 2>"$LOG" </dev/null)" && [[ -n "$code" ]] ||
    die "Failed: reading the access code. The whole output is in $LOG"
  echo
  echo "Open this link on this computer and sign in:"
  echo "  http://127.0.0.1:$PORT/code?code=$code"
}

build() { # $1 = service
  echo "Building the image. The first time takes a few minutes and needs the internet."
  step "building the image" compose build "$1"
}

prepare() {
  need_passwords
  build worker
  echo "Starting the database."
  start_database
  step "applying the database schema" compose run --rm --no-deps -T setup
}

# ---------------------------------------------------------------- the commands

demo() {
  prepare
  echo "Reading the documents."
  step "reading the documents" compose run --rm --no-deps -T worker python -m intake.worker
  sed -n 's/^intake: /  /p' "$LOG"
  start_page
  echo "Stop it with ./intake.sh down. The data stays."
}

# Line by line while the program runs, not at its end
show_lines() {
  local line
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in "intake: "*) printf '  %s\n' "${line#intake: }" ;; esac
  done
}

# The files in the inbox are for this user only, so the container reads them with the number of this user. It
# never runs as root
run() {
  local code=0 reason
  prepare
  mkdir -p "$INBOX"
  echo "Reading new .txt and .md files from $INBOX. Use made-up documents only."
  compose run --rm --no-deps -T --user "$(id -u):$(id -g)" worker python -m intake.worker \
    2>"$LOG" </dev/null | show_lines || code=$?
  if [[ $code -ne 0 ]]; then
    reason="$(own_error)"
    die "Failed: reading the documents. ${reason:-The whole output is in $LOG. See what is stored with ./intake.sh review --real.}"
  fi
  start_page
  echo "Stop it with ./intake.sh down --real. The data stays."
}

# A program that only reads: the history of a proposal or the report. $1 = what it does, the rest = the program
look() {
  local what="$1" running code=0 reason
  shift
  running="$(compose ps --quiet --status running database 2>/dev/null </dev/null || true)"
  start_database
  compose run --rm --no-deps -T history python -m "$@" 2>"$LOG" </dev/null || code=$?
  reason="$(own_error)"
  if grep -q "No module named" "$LOG"; then reason="The image is of an older version. Run $START first."; fi
  # It was stopped before, so it is stopped again
  [[ -n "$running" ]] || step "stopping the database" compose down
  [[ $code -eq 0 ]] || die "${reason:-Failed: $what. The whole output is in $LOG}"
}

# Prints the result. The container can't write to this computer, so the two files come with its output: lines after
# "record: " and after "wrong answer: ". "wrong answers recorded" is the last word: only then all lines are there, and
# both files get their names. Before it, "recorded" says that there is a recording. $1 = yes with --record
show_result() {
  local line complete=""
  if [[ -n "$1" ]]; then
    : >"$RECORDING.new"
    : >"$WRONG.new"
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ -n "$1" && "$line" == "record: "* ]]; then
      printf '%s\n' "${line#record: }" >>"$RECORDING.new"
    elif [[ -n "$1" && "$line" == "wrong answer: "* ]]; then
      printf '%s\n' "${line#wrong answer: }" >>"$WRONG.new"
    elif [[ -n "$1" && "$line" == recorded ]]; then
      complete=yes
    elif [[ -n "$1" && "$line" == "wrong answers recorded" ]]; then
      if [[ -n "$complete" ]]; then
        mv "$RECORDING.new" "$RECORDING"
        printf '%s\n' "The answers of the first repetition are in $RECORDING."
      fi
      mv "$WRONG.new" "$WRONG"
      printf '%s\n' "The wrong and rejected answers of all repetitions are in $WRONG."
    else
      printf '%s\n' "$line"
    fi
  done
  if [[ -n "$1" ]]; then rm -f "$RECORDING.new" "$WRONG.new"; fi
}

evaluate() { # $1 = nothing, --model or --model --record, each also after --seen or --unseen
  local code=0 reason service=eval record=""
  if [[ "$1" == *--model* ]]; then service=eval-model; fi
  if [[ "$1" == *--record ]]; then record=yes; fi
  build eval
  # shellcheck disable=SC2086 # split on purpose
  compose run --rm --no-deps -T "$service" python -m intake.evaluate $1 2>"$LOG" </dev/null |
    show_result "$record" || code=$?
  if [[ $code -ne 0 ]]; then
    reason="$(own_error)"
    die "Failed: scoring the examples. ${reason:-The whole output is in $LOG}"
  fi
}

reset() {
  local answer=""
  if [[ "$1" != "--yes" ]]; then
    printf 'This deletes the demo with all its documents, proposals and decisions. Type yes to go on: '
    read -r answer || true
    [[ "$answer" == yes ]] || die "Nothing was deleted."
  fi
  step "deleting the data of the demo" compose down --volumes
  echo "The data of the demo is deleted. ./intake.sh demo starts again."
}

# ---------------------------------------------------------------- what was asked for

wrong_use() { die "$(usage)" 2; }

command="${1:-}"
[[ $# -eq 0 ]] || shift
real="" rest="" # rest: every other argument
for arg in "$@"; do
  if [[ "$arg" == --real && -z "$real" ]]; then real=yes; else rest="${rest:+$rest }$arg"; fi
done
set_mode demo
if [[ "$command" == run || -n "$real" ]]; then set_mode real; fi

case "$command$real" in
  resetyes) die "reset is for the demo only: this script never deletes the data of real use. Nothing was changed." 2 ;;
  reviewyes | audityes | reportyes | downyes) ;;
  *yes) wrong_use ;;
esac
case "$command" in
  -h | --help | help)
    usage
    exit 0
    ;;
  demo | run | review | report | down) [[ -z "$rest" ]] || wrong_use ;;
  audit) [[ "$rest" =~ ^[0-9]+$ ]] || wrong_use ;;
  reset) [[ -z "$rest" || "$rest" == --yes ]] || wrong_use ;;
  eval)
    documents="" # --seen, --unseen or nothing
    for option in --seen --unseen; do
      case " $rest " in *" $option "*) ;; *) continue ;; esac
      [[ -z "$documents" ]] || wrong_use
      documents="$option"
      RECORDING="$STATE/recorded-answers-${option#--}.jsonl"
      WRONG="$STATE/wrong-answers-${option#--}.jsonl"
      rest=" $rest "
      rest="${rest/ $option / }" # once; a second one is wrong use
      rest="${rest# }" rest="${rest% }"
    done
    case "$rest" in
      "" | --model | "--model --record") ;;
      "--record --model") rest="--model --record" ;;
      --record) die "--record needs --model: only answers of the real model are recorded." 2 ;;
      *) wrong_use ;;
    esac
    rest="$documents${documents:+${rest:+ }}$rest"
    ;;
  *) wrong_use ;;
esac

# Settings first: what is missing is said before anything starts
case "$command$FLAG $rest" in
  "run --real "*)
    load_settings "ANTHROPIC_API_KEY REVIEWER_NAME INTAKE_MODEL LANGSMITH_API_KEY LANGSMITH_TRACING LANGSMITH_ENDPOINT"
    need_settings ANTHROPIC_API_KEY REVIEWER_NAME
    case "${LANGSMITH_TRACING:-}" in [Tt][Rr][Uu][Ee]) need_settings LANGSMITH_API_KEY ;; esac
    [[ "$(id -u)" -ne 0 ]] ||
      die "Run this as a normal user, not as root: the container reads your documents as you. Nothing was started."
    ;;
  "review --real "*)
    load_settings "REVIEWER_NAME"
    need_settings REVIEWER_NAME
    ;;
  "report --real "*) load_settings "INTAKE_PRICE_INPUT INTAKE_PRICE_OUTPUT" ;;
  "eval --model"* | "eval --seen --model"* | "eval --unseen --model"*)
    load_settings "ANTHROPIC_API_KEY INTAKE_MODEL INTAKE_PRICE_INPUT INTAKE_PRICE_OUTPUT LANGSMITH_API_KEY LANGSMITH_ENDPOINT"
    need_settings ANTHROPIC_API_KEY
    if [[ "$rest" == *--record && -e "$RECORDING" ]]; then
      die "There is a recording already, and it is never replaced: $RECORDING. Move it away first. Nothing was started."
    fi
    if [[ "$rest" == *--record && -e "$WRONG" ]]; then
      die "There is a file of wrong answers already, and it is never replaced: $WRONG. Move it away first. Nothing was started."
    fi
    ;;
esac

need_docker
case "$command" in
  demo)
    need_port
    demo
    ;;
  run)
    need_port
    run
    ;;
  review)
    need_data
    need_port
    start_database
    start_page
    ;;
  audit)
    need_data
    look "reading the history" intake.audit "$rest"
    ;;
  report)
    need_data
    look "reading the numbers" intake.report
    ;;
  eval)
    set_mode eval
    evaluate "$rest"
    ;;
  down)
    step "stopping $WHAT" compose down
    echo "Stopped. The data stays, $START goes on with it."
    ;;
  reset) reset "$rest" ;;
esac
