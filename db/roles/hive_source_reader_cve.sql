-- Read-only role of the shared memory in the plant database (PROJ-16). See docs/hive/README.md.
--
-- Not a numbered migration on purpose, like docs_findings_reader.sql: it needs its own two variables:
--   reader_user, reader_pw
-- The same role in all three source databases. Applied by ops/create-hive-db.sh. Idempotent: a second run
-- sets the password and brings the grants back to exactly this list. Nothing else in this database changes.
--
-- cve.findings_as_of runs with the caller's rights, also behind the view, so the role needs the columns
-- that function reads. analyses.evidence is one JSON column, so the grant covers all of it; the sync picks
-- three keys (hive/src/hive/sources/cve.py). Not granted: rationale, NVD description, raw records.

SELECT format('CREATE ROLE %I LOGIN', :'reader_user')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'reader_user') \gexec

SELECT format('ALTER ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT '
              'CONNECTION LIMIT 5', :'reader_user', :'reader_pw') \gexec
SELECT format('ALTER ROLE %I SET default_transaction_read_only = on', :'reader_user') \gexec
SELECT format('ALTER ROLE %I SET statement_timeout = ''30s''', :'reader_user') \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'reader_user') \gexec
SELECT format('REVOKE ALL ON SCHEMA cve FROM %I', :'reader_user') \gexec
SELECT format('GRANT USAGE ON SCHEMA cve TO %I', :'reader_user') \gexec
-- Also takes back column grants of an earlier version of this file
SELECT format('REVOKE ALL ON ALL TABLES IN SCHEMA cve FROM %I', :'reader_user') \gexec

SELECT format('GRANT SELECT (cve_id, host_id, final_priority, status) '
              'ON cve.current_findings TO %I', :'reader_user') \gexec
SELECT format('GRANT EXECUTE ON FUNCTION cve.findings_as_of(timestamptz) TO %I', :'reader_user') \gexec
SELECT format('GRANT SELECT (id, run_id, cve_id, host_id, final_priority, rule_priority, guard_result, '
              'needs_review, recommended_action, evidence, model, created_at) ON cve.analyses TO %I',
              :'reader_user') \gexec
SELECT format('GRANT SELECT (id, run_id, cve_id, host_id, event, reason, actor, rationale, valid_until, '
              'created_at) ON cve.finding_events TO %I', :'reader_user') \gexec
SELECT format('GRANT SELECT (cve_id, cvss_score, severity, kev_added, updated_at) '
              'ON cve.cves TO %I', :'reader_user') \gexec
