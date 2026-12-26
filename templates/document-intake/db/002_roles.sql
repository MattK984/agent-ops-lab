-- Two roles, so the part that reads documents can't approve them:
--   intake_worker  reads all, inserts documents, refused files and proposals
--   intake_review  reads all, inserts decisions, releases and events
-- Neither may update, delete, truncate or change the schema. Idempotent: a second run sets the passwords and
-- brings the grants back to exactly this list. The passwords come from the environment, so they are on no
-- command line.

\getenv worker_pw INTAKE_WORKER_PASSWORD
\getenv review_pw INTAKE_REVIEW_PASSWORD

SELECT format('CREATE ROLE %I LOGIN', u) FROM (VALUES ('intake_worker'), ('intake_review')) v(u)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = u) \gexec

ALTER ROLE intake_worker LOGIN PASSWORD :'worker_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
ALTER ROLE intake_review LOGIN PASSWORD :'review_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;

SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database()) \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO intake_worker, intake_review', current_database()) \gexec

REVOKE ALL ON SCHEMA intake FROM PUBLIC, intake_worker, intake_review;
GRANT USAGE ON SCHEMA intake TO intake_worker, intake_review;
REVOKE ALL ON ALL TABLES IN SCHEMA intake FROM PUBLIC, intake_worker, intake_review;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA intake FROM PUBLIC, intake_worker, intake_review;

GRANT SELECT ON ALL TABLES IN SCHEMA intake TO intake_worker, intake_review;
GRANT INSERT ON intake.documents, intake.refused_files, intake.proposals TO intake_worker;
GRANT INSERT ON intake.decisions, intake.releases, intake.events TO intake_review;
