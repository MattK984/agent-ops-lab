-- Read-only role for the dashboard (PROJ-13, Q-2.4-03). See docs/cve-triage/dashboard.md.
--
-- Not a numbered migration on purpose: ops/create-estate-db.sh and CI apply every file in
-- db/migrations with the agent's variables only, and this file needs its own two:
--   reader_user, reader_pw
-- Apply with `ops/dashboard.sh grant` (or `grant bank`), once per estate database. Idempotent:
-- a second run sets the password and brings the grants back to exactly this list.
--
-- Not granted, and never to be selected: runs.langsmith_trace, runs.error, analyses.langsmith_run_id,
-- analyses.embedding, cves.raw, notifications.document / message_id / last_error.
-- analyses.evidence is one JSON column, so the grant covers all of it; the queries in
-- dashboard/src/db/queries.ts read single keys.

SELECT format('CREATE ROLE %I LOGIN', :'reader_user')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'reader_user') \gexec

SELECT format('ALTER ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT '
              'CONNECTION LIMIT 5', :'reader_user', :'reader_pw') \gexec
SELECT format('ALTER ROLE %I SET default_transaction_read_only = on', :'reader_user') \gexec
SELECT format('ALTER ROLE %I SET statement_timeout = ''5s''', :'reader_user') \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'reader_user') \gexec
SELECT format('REVOKE ALL ON SCHEMA cve FROM %I', :'reader_user') \gexec
SELECT format('GRANT USAGE ON SCHEMA cve TO %I', :'reader_user') \gexec
-- Also takes back column grants of an earlier version of this file
SELECT format('REVOKE ALL ON ALL TABLES IN SCHEMA cve FROM %I', :'reader_user') \gexec

SELECT format('GRANT SELECT (id, status, started_at, finished_at, cost_usd) ON cve.runs TO %I',
              :'reader_user') \gexec
SELECT format('GRANT SELECT (cve_id, cvss_score, cvss_vector, kev_added, description) ON cve.cves TO %I',
              :'reader_user') \gexec
SELECT format('GRANT SELECT (id, run_id, cve_id, host_id, rule_priority, final_priority, rationale, '
              'recommended_action, evidence, guard_result, needs_review, model, prompt_version, created_at) '
              'ON cve.analyses TO %I', :'reader_user') \gexec
SELECT format('GRANT SELECT (id, run_id, cve_id, host_id, event, reason, created_at, actor, rationale, '
              'valid_until) ON cve.finding_events TO %I', :'reader_user') \gexec
SELECT format('GRANT SELECT (id, run_id, markdown) ON cve.digests TO %I', :'reader_user') \gexec
SELECT format('GRANT SELECT (id, kind, ref_ids, caption, status, sent_at) ON cve.notifications TO %I',
              :'reader_user') \gexec

-- cve.findings_as_of runs with the caller's rights, also behind the view: it reads the columns above.
SELECT format('GRANT EXECUTE ON FUNCTION cve.findings_as_of(timestamptz) TO %I', :'reader_user') \gexec
SELECT format('GRANT SELECT ON cve.current_findings, cve.current_decisions, cve.analysis_tiers TO %I',
              :'reader_user') \gexec
