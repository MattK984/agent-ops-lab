-- Two roles for document triage (PROJ-15), so no process can approve its own work:
--   docs_agent     reads all, inserts runs, documents, proposals and notifications. UPDATE only on run
--                  status and the delivery columns. No insert on decisions, releases or events.
--   docs_approver  reads proposals, decisions, releases, events and notifications; inserts decisions,
--                  releases and events. Updates nothing.
-- Neither may delete, truncate or change the schema.
--
-- Needs the psql variables agent_user / agent_pw / approver_user / approver_pw and must run in the docs
-- database: PUBLIC loses CONNECT here. ops/create-docs-db.sh does both. Idempotent; a second run sets the
-- passwords and brings the grants back to exactly this list.

SELECT format('CREATE ROLE %I LOGIN', u) FROM (VALUES (:'agent_user'), (:'approver_user')) v(u)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = u) \gexec

SELECT format('ALTER ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', u, p)
  FROM (VALUES (:'agent_user', :'agent_pw'), (:'approver_user', :'approver_pw')) v(u, p) \gexec

-- By default every role may connect to every database. Other databases keep that default.
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database()) \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I, %I', current_database(), :'agent_user', :'approver_user') \gexec

SELECT format('REVOKE ALL ON SCHEMA docs FROM %I, %I', :'agent_user', :'approver_user') \gexec
SELECT format('GRANT USAGE ON SCHEMA docs TO %I, %I', :'agent_user', :'approver_user') \gexec
SELECT format('REVOKE ALL ON ALL TABLES IN SCHEMA docs FROM %I, %I', :'agent_user', :'approver_user') \gexec
SELECT format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA docs FROM %I, %I', :'agent_user', :'approver_user') \gexec

SELECT format('GRANT SELECT ON ALL TABLES IN SCHEMA docs TO %I', :'agent_user') \gexec
SELECT format('GRANT INSERT ON docs.runs, docs.documents, docs.proposals, docs.notifications TO %I',
              :'agent_user') \gexec
SELECT format('GRANT UPDATE (status, finished_at, error) ON docs.runs TO %I', :'agent_user') \gexec
SELECT format('GRANT UPDATE (status, attempts, last_error, message_id, last_attempt_at, sent_at) '
              'ON docs.notifications TO %I', :'agent_user') \gexec
SELECT format('GRANT USAGE ON SEQUENCE docs.runs_id_seq, docs.proposals_id_seq, docs.notifications_id_seq '
              'TO %I', :'agent_user') \gexec

SELECT format('GRANT SELECT ON docs.proposals, docs.decisions, docs.releases, docs.events, '
              'docs.notifications TO %I', :'approver_user') \gexec
SELECT format('GRANT INSERT ON docs.decisions, docs.releases, docs.events TO %I', :'approver_user') \gexec
SELECT format('GRANT USAGE ON SEQUENCE docs.decisions_id_seq, docs.releases_id_seq, docs.events_id_seq '
              'TO %I', :'approver_user') \gexec
