#!/usr/bin/env bash
# The real round trip of the backup (PROJ-25): five databases in a real Postgres, backup, fetch, restore test, then the
# real restore of docs/backup.md on a volume that db/init has already filled. Needs Docker and age. CI runs it
# (backup.yml); the offline tests are test_backup.sh, test_fetch_backups.sh and test_restore_test.sh.
#   ops/tests/check_backup.sh
#
# Works on a copy of this repo with its own project name, network, .env, lock file and folders, refuses the project of
# the real stack, and removes only what it has created. The keys are made here and thrown away.
set -euo pipefail
SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROJECT="${BACKUP_TEST_PROJECT:-agent-ops-backup-test-$$}"
[[ "$PROJECT" =~ ^[a-z0-9][a-z0-9_-]*$ && "$PROJECT" != agent-ops ]] ||
  { echo "refused: this check never runs with the project agent-ops of the real stack" >&2; exit 1; }
DOCKER="${DOCKER:-docker}"
AGE="${AGE:-age}"
AGE_KEYGEN="${AGE_KEYGEN:-age-keygen}"
export DOCKER AGE
unset COMPOSE_FILE COMPOSE_ENV_FILES COMPOSE_PROFILES AGENT_OPS_ENV_FILE AGENT_OPS_JOB_LOG
[[ -z "$("$DOCKER" volume ls -q --filter "name=^${PROJECT}_")" ]] ||
  { echo "refused: there are volumes of a project $PROJECT already" >&2; exit 1; }

W="$(mktemp -d)"
REPO="$W/repo"
export COMPOSE_PROJECT_NAME="$PROJECT" AGENT_OPS_LOCK_FILE="$W/jobs.lock"
writer=""
clean_up() {
  [[ -z "$writer" ]] || kill "$writer" 2>/dev/null || true
  [[ ! -f "$REPO/compose.yaml" ]] || (cd "$REPO" && "$DOCKER" compose down --volumes >/dev/null 2>&1) || true
  rm -rf "${W:?}"
}
trap clean_up EXIT

fail() { echo "FAILED: $1" >&2; exit 1; }
ok() { echo "ok: $1"; }
step() { printf '\n== %s\n' "$1"; }

mkdir -p "$REPO" "$W/tmp" "$W/outside"
cp -R "$SOURCE/ops" "$SOURCE/db" "$SOURCE/docs" "$REPO/"
# The network has a fixed name in compose.yaml, so the copy gets another one
sed "s/^    name: agent-ops\$/    name: $PROJECT/; s/^name: agent-ops\$/name: $PROJECT/" "$SOURCE/compose.yaml" >"$REPO/compose.yaml"
[[ "$(grep -c "name: $PROJECT\$" "$REPO/compose.yaml")" -eq 2 ]] || fail "compose.yaml has another form than this check knows"
"$AGE_KEYGEN" -o "$W/key" 2>/dev/null
"$AGE_KEYGEN" -o "$W/other-key" 2>/dev/null
secret() { od -An -N12 -tx1 /dev/urandom | tr -d ' \n'; }
{
  printf 'POSTGRES_USER=agent_ops\nPOSTGRES_DB=agent_ops\nCVE_AGENT_USER=cve_agent\nAGENT_OPS_SCHEDULE=off\n'
  for key in POSTGRES CVE_AGENT NEWS_AGENT DOCS_AGENT DOCS_APPROVER DOCS_FINDINGS HIVE_WRITER HIVE_READER HIVE_SOURCE; do
    echo "${key}_PASSWORD=$(secret)"
  done
  echo "BACKUP_AGE_RECIPIENT=$("$AGE_KEYGEN" -y "$W/key")"
} >"$REPO/.env"
cd "$REPO"

psql_in() { "$DOCKER" compose exec -T postgres sh -c 'exec psql -X -q -At -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$1" -f -' _ "$1"; }
# db/init runs in a temporary server that answers only on the socket, so wait for 127.0.0.1 too
start_postgres() {
  local tries=0
  "$DOCKER" compose up -d --wait postgres
  until "$DOCKER" compose exec -T postgres pg_isready -q -h 127.0.0.1; do
    tries=$((tries + 1))
    [[ $tries -lt 60 ]] || fail "Postgres did not start"
    sleep 1
  done
}
DATABASES="agent_ops agent_ops_bank agent_ops_docs agent_ops_hive agent_ops_news"
# Everything that has to come back: fingerprints, the hashed passwords of all roles, rights on the databases
state() {
  local db
  for db in $DATABASES; do
    echo "-- $db"
    psql_in "$db" <ops/fingerprints.sql | LC_ALL=C sort
  done
  psql_in postgres <<'SQL'
SELECT rolname, rolsuper, rolcanlogin, rolconnlimit, rolpassword FROM pg_authid WHERE rolname !~ '^pg_' ORDER BY 1;
SELECT datname, pg_get_userbyid(datdba), (SELECT string_agg(a::text, ' ' ORDER BY a::text) FROM unnest(datacl) a) FROM pg_database WHERE datname LIKE 'agent_ops%' ORDER BY 1;
SQL
}
leftovers() {
  "$DOCKER" ps -aq --filter name=agent-ops-restore-test-
  "$DOCKER" volume ls -q | sort | comm -13 "$W/volumes" -
  ls -A "$W/tmp"
}

# ---------------------------------------------------------------- the stack: five databases with some rows
step "five databases with all schemas"
start_postgres
for file in db/migrations/*.sql; do
  "$DOCKER" compose exec -T postgres sh -c \
    'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v agent_user=cve_agent -v agent_pw="$1" -f -' \
    _ "$(sed -n 's/^CVE_AGENT_PASSWORD=//p' .env)" <"$file" >/dev/null
done
ops/create-estate-db.sh agent_ops_bank | tail -n 1
ops/create-docs-db.sh | tail -n 1
ops/create-news-db.sh | tail -n 1
ops/create-hive-db.sh | tail -n 1
[[ "$(psql_in postgres <<<"SELECT string_agg(datname, ' ' ORDER BY datname) FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres'")" == "$DATABASES" ]] ||
  fail "five databases expected"

estate() { # $1 = end of the acceptance, $2 = 1: revoked afterwards. The names are made up
  cat <<SQL
INSERT INTO cve.runs (window_start, window_end, status, cost_usd) VALUES ('2027-01-01', '2027-01-02 03:04:05.678901+02', 'ok', 0.0123);
INSERT INTO cve.cves (cve_id, cvss_score, cwe, kev_added, description, raw)
  VALUES ('CVE-2026-0001', 9.8, '{CWE-79,"with, comma"}', '2026-12-24', E'Überlauf\nzweite Zeile | "x"', '{"a": [1, null, "ü"]}');
INSERT INTO cve.analyses (run_id, cve_id, host_id, rule_priority, final_priority, rationale, guard_result, embedding)
  SELECT 1, 'CVE-2026-0001', 'hmi-' || n, 'P1', 'P1', 'made up', 'passed',
         (SELECT array_agg(sin(n * i)::real) FROM generate_series(1, 384) i)::vector FROM generate_series(1, 300) n;
INSERT INTO cve.finding_events (cve_id, host_id, event, reason, actor, rationale, valid_until)
  VALUES ('CVE-2026-0001', 'hmi-01', 'decision', 'risk_accepted', 'Kim PRIVATE',
          '{"control": "PRIVATE", "basis": {"cvss": 9.8, "kev": true, "software": "x", "rule": "x", "prompt_version": "x"}}', '$1');
SQL
  [[ -z "${2:-}" ]] || echo "INSERT INTO cve.finding_events (cve_id, host_id, event, reason, actor, rationale)
    VALUES ('CVE-2026-0001', 'hmi-01', 'decision', 'acceptance_revoked', 'Kim PRIVATE', '{}');"
}
estate 2027-03-31 | psql_in agent_ops
estate 2027-06-30 1 | psql_in agent_ops_bank
psql_in agent_ops_docs <<'SQL'
INSERT INTO docs.runs (status, started_at) VALUES ('ok', now());
INSERT INTO docs.documents SELECT encode(sha256(n::text::bytea), 'hex'), 1, n || '.txt', 'Zutritt für Wartung', now() FROM generate_series(1, 20) n;
SQL
psql_in agent_ops_news <<'SQL'
INSERT INTO news.runs (job, status, started_at) VALUES ('collect', 'ok', now());
INSERT INTO news.items (run_id, source, title, url, url_key, published_at, excerpt, cves, first_seen_at)
  VALUES (1, 'made-up', 'Ein Titel', 'https://example.org/1', 'example.org/1', now(), '', '{CVE-2026-0001}', now());
SQL
psql_in agent_ops_hive <<'SQL'
INSERT INTO hive.runs (status, started_at) VALUES ('ok', now());
INSERT INTO hive.entities VALUES ('asset', 'hmi-01', 'HMI 1', now()), ('cve', 'CVE-2026-0001', 'CVE-2026-0001', now());
SQL
state >"$W/live"
"$DOCKER" volume ls -q | sort >"$W/volumes"
export TMPDIR="$W/tmp"

# ---------------------------------------------------------------- the three scripts, as a person calls them
step "backup, while somebody writes"
# As the approver can: new rows between dump and fingerprints must not make them differ.
# A stop file ends the loop: a kill would leave the running INSERT alive, and its row could land after the DELETE
(while [[ ! -e "$W/stop-writer" ]] && psql_in agent_ops_docs <<<"INSERT INTO docs.runs (status, started_at) VALUES ('ok', now());" 2>/dev/null; do :; done) &
writer=$!
ops/run-job.sh backup-daily --force
touch "$W/stop-writer"
wait "$writer"
writer=""
psql_in agent_ops_docs <<<"DELETE FROM docs.runs WHERE id > 1;"
name="$(ls .state/backups | grep '\.age$')"
[[ "$(wc -l <<<"$name")" -eq 1 && -f ".state/backups/$name.sha256" ]] || fail "one backup with its checksum expected"
[[ "$(stat -c %a .state/backups) $(stat -c %a ".state/backups/$name")" == "700 600" ]] || fail "the backup is not private"
[[ -z "$(leftovers)" ]] || fail "the backup has left something: $(leftovers)"
if "$AGE" -d -i "$W/other-key" ".state/backups/$name" >/dev/null 2>&1; then fail "another key opens the backup"; fi
ok "one encrypted backup, nothing left behind"

step "fetch"
# Stands for the way to the server: runs the command here
printf '#!/usr/bin/env bash\nexec sh -c "${!#}"\n' >"$W/ssh"
chmod +x "$W/ssh"
SSH="$W/ssh" OSASCRIPT=true ops/fetch-backups.sh server "$REPO" "$W/outside"
cmp ".state/backups/$name" "$W/outside/$name" || fail "the copy differs"
[[ -f .state/backup-fetched ]] || fail "the server was not told"
ops/fetch-backups.sh --status "$W/outside"
ok "the copy outside"

step "restore test, from the copy outside"
decrypt() { "$AGE" -d -i "$W/key" "$W/outside/$name"; }
decrypt | ops/restore-test.sh | tee "$W/out"
for db in $DATABASES; do grep -qE "^$db: [0-9,]+ tables?, [0-9,]+ rows?, same$" "$W/out" || fail "$db is missing"; done
grep -qx "agent_ops: newest risk decision #1, CVE-2026-0001 on hmi-01, accepted until 2027-03-31" "$W/out" || fail "newest risk decision"
grep -qx "agent_ops_bank: newest risk decision #2, CVE-2026-0001 on hmi-01, revoked" "$W/out" || fail "revoked risk decision"
grep -qx "agent_ops_docs: append-only protection works, docs.documents refuses a DELETE" "$W/out" || fail "protection"
if grep -q PRIVATE "$W/out"; then fail "a person's name or free text in the output"; fi
[[ -z "$(leftovers)" ]] || fail "the restore test has left something: $(leftovers)"
ok "every table is the same"

# refused <what> <text>: the archive on stdin must fail with this text, and leave nothing behind
refused() {
  if ops/restore-test.sh >"$W/out" 2>&1; then fail "$1 passed"; fi
  cat "$W/out"
  grep -qF -- "$2" "$W/out" || fail "$1: \"$2\" expected"
  if grep -q 'restore test passed' "$W/out"; then fail "$1 says that it passed"; fi
  [[ -z "$(leftovers)" ]] || fail "$1 has left something: $(leftovers)"
  ok "$1 fails"
}
step "archives that must fail"
decrypt >"$W/archive"
mkdir "$W/open"
tar -xf "$W/archive" -C "$W/open"
tar -tf "$W/archive" >"$W/members"
sed -i -E '1s/[0-9]+$/1&/' "$W/open/agent_ops_docs.fingerprints"
tar -C "$W/open" -cf - -T "$W/members" | refused "one changed fingerprint" "agent_ops_docs: NOT the same: docs."
head -c "$(($(stat -c %s "$W/archive") / 2))" "$W/archive" | refused "a truncated archive" "cut off"
last="$(tar -tRf "$W/archive" | sed -n 's/^block \([0-9]*\): agent_ops_news.fingerprints$/\1/p')"
[[ -n "$last" ]] || fail "tar names no block"
head -c "$((last * 512))" "$W/archive" | refused "an archive cut between two members" "agent_ops_news.fingerprints is missing"
refused "an empty archive" "the archive is empty" </dev/null
state | diff "$W/live" - || fail "the live databases have changed"
ok "the live databases are untouched"

# ---------------------------------------------------------------- the commands of docs/backup.md, on a new server
step "the real restore, on a volume that db/init has already filled"
"$DOCKER" compose down --volumes
start_postgres
[[ "$(psql_in agent_ops <<<"SELECT to_regclass('cve.analyses') IS NOT NULL")" == t ]] || fail "db/init has not run"
block() { # $1 = name: the commands below this mark in the docs
  awk -v mark="<!-- check_backup.sh: $1 -->" '$0 == mark { on = 1; next } on && /^```bash$/ { code = 1; next }
    code && /^```$/ { exit } code' docs/backup.md
}
mkdir -m 700 restore
decrypt | tar -xf - -C restore
for part in roles databases compare; do
  block "$part" >"$W/$part.sh"
  [[ -s "$W/$part.sh" ]] || fail "docs/backup.md has no commands for: $part"
  cat "$W/$part.sh"
  bash -euo pipefail "$W/$part.sh" 2>&1 | tee "$W/$part.out"
done
[[ "$(grep -c ERROR "$W/roles.out")" -eq 1 ]] && grep -q 'role "agent_ops" already exists' "$W/roles.out" ||
  fail "exactly one error expected: the owner exists"
for db in $DATABASES; do grep -qx "$db: same" "$W/compare.out" || fail "$db is not the same"; done
# The rows that were written during the backup are part of it, so leave them out here
psql_in agent_ops_docs <<<"DELETE FROM docs.runs WHERE id > 1;"
state | diff "$W/live" - || fail "tables, passwords or rights differ"
ok "tables, passwords and rights are back"
printf '\nThe backup can be restored.\n'
