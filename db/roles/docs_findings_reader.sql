-- Read-only role of document triage in the plant database (PROJ-15). See docs/doc-triage/README.md.
--
-- Not a numbered migration on purpose, like dashboard_reader.sql: it needs its own two variables:
--   reader_user, reader_pw
-- Applied to CVE_DB by ops/create-docs-db.sh. Idempotent: a second run sets the password and brings the
-- grants back to exactly this list. Nothing else in this database changes.
--
-- cve.findings_as_of runs with the caller's rights, also behind the view, so the role needs the columns
-- that function reads. analyses.evidence is one JSON column, so the grant covers all of it; the job
-- selects six columns of the view only (agents/doc_triage/src/doc_triage/findings.py).

SELECT format('CREATE ROLE %I LOGIN', :'reader_user')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'reader_user') \gexec

SELECT format('ALTER ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT '
              'CONNECTION LIMIT 5', :'reader_user', :'reader_pw') \gexec
SELECT format('ALTER ROLE %I SET default_transaction_read_only = on', :'reader_user') \gexec
SELECT format('ALTER ROLE %I SET statement_timeout = ''5s''', :'reader_user') \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'reader_user') \gexec
SELECT format('REVOKE ALL ON SCHEMA cve FROM %I', :'reader_user') \gexec
SELECT format('GRANT USAGE ON SCHEMA cve TO %I', :'reader_user') \gexec
-- Also takes back column grants of an earlier version of this file
SELECT format('REVOKE ALL ON ALL TABLES IN SCHEMA cve FROM %I', :'reader_user') \gexec

SELECT format('GRANT SELECT (cve_id, host_id, final_priority, status, recommended_action, guard_result) '
              'ON cve.current_findings TO %I', :'reader_user') \gexec
SELECT format('GRANT EXECUTE ON FUNCTION cve.findings_as_of(timestamptz) TO %I', :'reader_user') \gexec
SELECT format('GRANT SELECT (id, run_id, cve_id, host_id, final_priority, rule_priority, guard_result, '
              'needs_review, recommended_action, evidence, created_at) ON cve.analyses TO %I',
              :'reader_user') \gexec
SELECT format('GRANT SELECT (id, run_id, cve_id, host_id, event, reason, created_at) '
              'ON cve.finding_events TO %I', :'reader_user') \gexec
SELECT format('GRANT SELECT (cve_id, cvss_score, kev_added) ON cve.cves TO %I', :'reader_user') \gexec
