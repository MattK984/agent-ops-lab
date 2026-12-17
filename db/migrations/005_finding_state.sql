-- Current-finding state (Q-2.3-06, PROJ-7): which pairs are still open.
--
--   cve.finding_events       append-only: `retired` / `reopened` per (CVE, host), with run, reason, detail
--   cve.findings_as_of(T)    one row per pair as of T: latest analysis + deferred + status open | retired
--   cve.current_findings     the function at the current time; read by the weekly digest, the deferred
--                            backlog and (cycle 2.4) the dashboard
--
-- A pair is retired when its latest event (before T) is `retired` and newer than its latest analysis;
-- every other pair is open. A later analysis or a `reopened` event makes it open again.
-- "Newer" means written by a later run (cve.runs ids are issued in order; inside one run the events
-- are written before the analyses), so the order holds even inside a single transaction.
-- The agent may only SELECT and INSERT events: no UPDATE/DELETE/TRUNCATE grant, and triggers block
-- them for every role (like cve.analyses). See docs/cve-triage/current-state.md.
--
-- Apply by hand as the owner (idempotent), with the agent role name as a psql variable:
--   docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v agent_user=cve_agent -f -' < db/migrations/005_finding_state.sql

CREATE TABLE IF NOT EXISTS cve.finding_events (
    id          bigserial PRIMARY KEY,
    run_id      bigint NOT NULL REFERENCES cve.runs(id),
    cve_id      text NOT NULL REFERENCES cve.cves(cve_id),
    host_id     text NOT NULL,
    event       text NOT NULL CHECK (event IN ('retired', 'reopened')),
    reason      text NOT NULL
                CHECK (reason IN ('not_affected', 'needs_review', 'host_removed', 'affected_again')),
    detail      jsonb NOT NULL DEFAULT '{}'::jsonb,   -- matcher result + detail, inventory file hash
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS finding_events_pair_idx ON cve.finding_events (cve_id, host_id, id);

-- Same trigger function as cve.analyses; it now names the table it protects.
CREATE OR REPLACE FUNCTION cve.block_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'cve.% is append-only (% blocked)', TG_TABLE_NAME, TG_OP;
END;
$$;

DROP TRIGGER IF EXISTS finding_events_append_only ON cve.finding_events;
CREATE TRIGGER finding_events_append_only
    BEFORE UPDATE OR DELETE ON cve.finding_events
    FOR EACH ROW EXECUTE FUNCTION cve.block_mutation();
-- a row trigger does not fire for TRUNCATE
DROP TRIGGER IF EXISTS finding_events_no_truncate ON cve.finding_events;
CREATE TRIGGER finding_events_no_truncate
    BEFORE TRUNCATE ON cve.finding_events
    FOR EACH STATEMENT EXECUTE FUNCTION cve.block_mutation();

-- The one definition of "current findings". Only rows created before as_of count.
CREATE OR REPLACE FUNCTION cve.findings_as_of(as_of timestamptz)
RETURNS TABLE (
    analysis_id        bigint,
    cve_id             text,
    host_id            text,
    final_priority     text,
    rule_priority      text,
    guard_result       text,
    needs_review       boolean,
    recommended_action text,
    created_at         timestamptz,
    route              text,
    cvss               double precision,
    kev                boolean,
    deferred           boolean,
    status             text,
    retired_at         timestamptz,
    retire_reason      text
)
LANGUAGE sql STABLE SECURITY INVOKER AS $$
    WITH latest AS (
        SELECT DISTINCT ON (a.cve_id, a.host_id)
               a.id, a.run_id, a.cve_id, a.host_id, a.final_priority, a.rule_priority, a.guard_result,
               a.needs_review, a.recommended_action, a.created_at,
               coalesce(a.evidence->>'route', 'llm') AS route,
               ((a.evidence->'fingerprint'->>'deferred')::boolean IS TRUE
                OR a.evidence->>'model_error' IS NOT NULL) AS deferred   -- same rule as the backlog pass
          FROM cve.analyses a
         WHERE a.created_at < as_of
         ORDER BY a.cve_id, a.host_id, a.id DESC
    ), last_event AS (
        SELECT DISTINCT ON (e.cve_id, e.host_id) e.cve_id, e.host_id, e.run_id, e.event, e.reason, e.created_at
          FROM cve.finding_events e
         WHERE e.created_at < as_of
         ORDER BY e.cve_id, e.host_id, e.id DESC
    )
    SELECT l.id, l.cve_id, l.host_id, l.final_priority, l.rule_priority, l.guard_result,
           l.needs_review, l.recommended_action, l.created_at, l.route,
           c.cvss_score::float, c.kev_added IS NOT NULL, l.deferred,
           CASE WHEN r.retired THEN 'retired' ELSE 'open' END,
           CASE WHEN r.retired THEN e.created_at END,
           CASE WHEN r.retired THEN e.reason END
      FROM latest l
      JOIN cve.cves c ON c.cve_id = l.cve_id
      LEFT JOIN last_event e ON e.cve_id = l.cve_id AND e.host_id = l.host_id
      CROSS JOIN LATERAL (SELECT coalesce(e.event = 'retired' AND e.run_id > l.run_id, false)
                                 AS retired) r
$$;

-- clock_timestamp(), not now(): inside one transaction now() is its start time, and rows written
-- in it would not count yet. Outside a transaction both are the same moment.
CREATE OR REPLACE VIEW cve.current_findings AS
    SELECT * FROM cve.findings_as_of(clock_timestamp());

SELECT format('GRANT SELECT, INSERT ON cve.finding_events TO %I', :'agent_user') \gexec
SELECT format('GRANT USAGE ON SEQUENCE cve.finding_events_id_seq TO %I', :'agent_user') \gexec
SELECT format('GRANT EXECUTE ON FUNCTION cve.findings_as_of(timestamptz) TO %I', :'agent_user') \gexec
SELECT format('GRANT SELECT ON cve.current_findings TO %I', :'agent_user') \gexec
