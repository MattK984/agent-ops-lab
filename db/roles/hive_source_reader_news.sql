-- Read-only role of the shared memory in the news digest database (PROJ-16). See docs/hive/README.md.
--
-- Not a numbered migration on purpose, like docs_findings_reader.sql: it needs its own two variables:
--   reader_user, reader_pw
-- The same role in all three source databases. Applied by ops/create-hive-db.sh. Idempotent: a second run
-- sets the password and brings the grants back to exactly this list. Nothing else in this database changes.
--
-- Not granted: items.excerpt and every other table, so no model answer either.

SELECT format('CREATE ROLE %I LOGIN', :'reader_user')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'reader_user') \gexec

SELECT format('ALTER ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT '
              'CONNECTION LIMIT 5', :'reader_user', :'reader_pw') \gexec
SELECT format('ALTER ROLE %I SET default_transaction_read_only = on', :'reader_user') \gexec
SELECT format('ALTER ROLE %I SET statement_timeout = ''30s''', :'reader_user') \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'reader_user') \gexec
SELECT format('REVOKE ALL ON SCHEMA news FROM %I', :'reader_user') \gexec
SELECT format('GRANT USAGE ON SCHEMA news TO %I', :'reader_user') \gexec
-- Also takes back column grants of an earlier version of this file
SELECT format('REVOKE ALL ON ALL TABLES IN SCHEMA news FROM %I', :'reader_user') \gexec

SELECT format('GRANT SELECT (id, source, title, url, published_at, cves, first_seen_at) '
              'ON news.items TO %I', :'reader_user') \gexec
