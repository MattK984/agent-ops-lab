-- Least privilege for the news digest (PROJ-14): the job never connects as the database owner.
-- Read and append everywhere; UPDATE only on run status, delivered_at and the delivery columns.
-- No DELETE, no TRUNCATE, no DDL. news.assessments is append-only twice: grants and trigger.
--
-- Needs the psql variables agent_user / agent_pw and must run in the news database, never in an
-- estate database: PUBLIC loses CONNECT here. ops/create-news-db.sh does both. Idempotent; a second
-- run sets the password and brings the grants back to exactly this list.

SELECT format('CREATE ROLE %I LOGIN', :'agent_user')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'agent_user') \gexec

SELECT format('ALTER ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE',
              :'agent_user', :'agent_pw') \gexec

-- By default every role may connect to every database. Other databases keep that default.
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database()) \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'agent_user') \gexec

SELECT format('REVOKE ALL ON SCHEMA news FROM %I', :'agent_user') \gexec
SELECT format('GRANT USAGE ON SCHEMA news TO %I', :'agent_user') \gexec
SELECT format('REVOKE ALL ON ALL TABLES IN SCHEMA news FROM %I', :'agent_user') \gexec

SELECT format('GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA news TO %I', :'agent_user') \gexec
SELECT format('GRANT UPDATE (status, finished_at, error) ON news.runs TO %I', :'agent_user') \gexec
SELECT format('GRANT UPDATE (delivered_at) ON news.digests TO %I', :'agent_user') \gexec
SELECT format('GRANT UPDATE (status, attempts, last_error, message_id, last_attempt_at, sent_at, '
              'reported_at) ON news.notifications TO %I', :'agent_user') \gexec
SELECT format('GRANT USAGE ON ALL SEQUENCES IN SCHEMA news TO %I', :'agent_user') \gexec
