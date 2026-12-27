-- Only a person can accept a risk (PROJ-22, Q-2.5-08).
--
--   cve_risk_owner           NEW role for a person, never for a job. It may insert decision events and nothing
--                            else. Created without a login and without a password; switched on by hand, see
--                            docs/cve-triage/decisions.md. The role belongs to the whole server, its grants
--                            to one database: every estate database needs this file.
--   cve.finding_events       gains `recorded_by`, the login that wrote the row, set by the database
--                            (session_user, so SET ROLE does not hide who it was). Empty = written before this file.
--   the agent role           loses the table-wide INSERT on cve.finding_events. It keeps the six columns of a
--                            state event; a decision needs `actor` and `rationale`, so the agent cannot write one.
--   finding_events_acceptance_complete
--                            an acceptance with a login needs either a control or a reason for having none, and
--                            a basis with the frozen facts. Older decisions are exempt.
--
-- cve.current_decisions keeps its columns; read recorded_by from cve.finding_events by id.
-- Written by `python -m cve_triage.decide` (service cve-decide), read by `python -m cve_triage.explain`.
--
-- Do NOT apply 002 to 006 again on a database that holds decisions. 005 gives the agent its table-wide INSERT
-- back and brings back an old cve.findings_as_of; 002 takes away the agent's read access to cve.finding_events;
-- 006 stops on stored approvals. If it happened: apply the following migrations again in order, this file last.
-- Where 006 stops, run only its cve.findings_as_of statement, then 007 and 008. To change the agent's
-- password use \password for that role, not 002.
--
-- Apply by hand as the owner (idempotent), with the agent role name as a psql variable:
--   docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v agent_user=cve_agent -f -' < db/migrations/008_risk_owner.sql

SELECT format('CREATE ROLE %I NOLOGIN', 'cve_risk_owner')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cve_risk_owner') \gexec
SELECT format('ALTER ROLE %I NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT CONNECTION LIMIT 3', 'cve_risk_owner') \gexec

-- Two statements on purpose: with one, every old row would carry the owner's name
ALTER TABLE cve.finding_events ADD COLUMN IF NOT EXISTS recorded_by text;
ALTER TABLE cve.finding_events ALTER COLUMN recorded_by SET DEFAULT session_user;

ALTER TABLE cve.finding_events DROP CONSTRAINT IF EXISTS finding_events_acceptance_complete;
ALTER TABLE cve.finding_events ADD CONSTRAINT finding_events_acceptance_complete CHECK (
    recorded_by IS NULL OR reason <> 'risk_accepted' OR (
        (coalesce(btrim(rationale->>'control'), '') <> '')
          <> (coalesce(btrim(rationale->>'no_control_reason'), '') <> '')
        AND coalesce(rationale->'basis' ?& ARRAY['cvss', 'kev', 'software', 'rule', 'prompt_version'], false)
    )
);

-- The agent: the columns of a state event only
SELECT format('REVOKE INSERT ON cve.finding_events FROM %I', :'agent_user') \gexec
SELECT format('GRANT INSERT (run_id, cve_id, host_id, event, reason, detail) ON cve.finding_events TO %I', :'agent_user') \gexec

-- The risk owner: the columns of a decision only, and reading what a decision is based on
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), 'cve_risk_owner') \gexec
SELECT format('REVOKE ALL ON ALL TABLES IN SCHEMA cve FROM %I', 'cve_risk_owner') \gexec
SELECT format('GRANT USAGE ON SCHEMA cve TO %I', 'cve_risk_owner') \gexec
SELECT format('GRANT SELECT ON cve.analyses, cve.cves, cve.finding_events, cve.current_findings, cve.current_decisions, cve.analysis_tiers TO %I', 'cve_risk_owner') \gexec
SELECT format('GRANT EXECUTE ON FUNCTION cve.findings_as_of(timestamptz) TO %I', 'cve_risk_owner') \gexec
SELECT format('GRANT INSERT (cve_id, host_id, event, reason, actor, rationale, valid_until) ON cve.finding_events TO %I', 'cve_risk_owner') \gexec
SELECT format('GRANT USAGE ON SEQUENCE cve.finding_events_id_seq TO %I', 'cve_risk_owner') \gexec
