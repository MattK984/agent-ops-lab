-- Two roles for the shared memory (PROJ-16):
--   hive_writer    the sync: reads all, inserts runs, entities and facts, updates only the bookkeeping
--                  columns of hive.runs
--   hive_reader    the questions (`ask`, later MCP): SELECT only, read-only transactions, 5 s per statement
-- Neither may delete, truncate or change the schema. The third role, hive_source_reader, lives in the
-- three source databases (db/roles/hive_source_reader_*.sql) and cannot connect here.
--
-- Needs the psql variables writer_user / writer_pw / reader_user / reader_pw and must run in the hive
-- database: PUBLIC loses CONNECT here. ops/create-hive-db.sh does both. Idempotent; a second run sets the
-- passwords and brings the grants back to exactly this list.

SELECT format('CREATE ROLE %I LOGIN', u) FROM (VALUES (:'writer_user'), (:'reader_user')) v(u)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = u) \gexec

SELECT format('ALTER ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT '
              'CONNECTION LIMIT 5', u, p)
  FROM (VALUES (:'writer_user', :'writer_pw'), (:'reader_user', :'reader_pw')) v(u, p) \gexec
SELECT format('ALTER ROLE %I SET default_transaction_read_only = on', :'reader_user') \gexec
SELECT format('ALTER ROLE %I SET statement_timeout = ''5s''', :'reader_user') \gexec

-- By default every role may connect to every database. Other databases keep that default.
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database()) \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I, %I', current_database(), :'writer_user', :'reader_user') \gexec

SELECT format('REVOKE ALL ON SCHEMA hive FROM %I, %I', :'writer_user', :'reader_user') \gexec
SELECT format('GRANT USAGE ON SCHEMA hive TO %I, %I', :'writer_user', :'reader_user') \gexec
SELECT format('REVOKE ALL ON ALL TABLES IN SCHEMA hive FROM %I, %I', :'writer_user', :'reader_user') \gexec
SELECT format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA hive FROM %I, %I', :'writer_user', :'reader_user') \gexec

SELECT format('GRANT SELECT ON ALL TABLES IN SCHEMA hive TO %I, %I', :'writer_user', :'reader_user') \gexec
SELECT format('GRANT EXECUTE ON FUNCTION hive.facts_known(timestamptz), hive.facts_as_of(timestamptz) TO %I, %I',
              :'writer_user', :'reader_user') \gexec

SELECT format('GRANT INSERT ON hive.runs, hive.entities, hive.facts TO %I', :'writer_user') \gexec
SELECT format('GRANT UPDATE (status, finished_at, sources, consistency, error) ON hive.runs TO %I',
              :'writer_user') \gexec
SELECT format('GRANT USAGE ON SEQUENCE hive.runs_id_seq, hive.facts_id_seq TO %I', :'writer_user') \gexec
