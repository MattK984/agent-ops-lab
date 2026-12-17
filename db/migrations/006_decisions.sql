-- Risk-acceptance decisions (PROJ-8): a third kind of finding event, written by a person.
--
--   cve.finding_events       gains `decision` events (reason risk_accepted | acceptance_revoked) with
--                            actor, rationale (options, risk, note, synthetic, basis) and valid_until;
--                            run_id is NULL for them. finding_events_kind_shape keeps the kinds apart.
--   cve.findings_as_of(T)    unchanged signature; open/retired reads only `retired` / `reopened`, so a
--                            decision never changes the state of a pair
--   cve.current_decisions    the latest decision event per pair (explain tool, later the dashboard)
--
-- The table stays append-only (005 triggers) and the agent keeps SELECT, INSERT and the sequence.
-- Written by `python -m cve_triage.decide`, read by `python -m cve_triage.explain`.
-- See docs/cve-triage/decisions.md.
--
-- Apply by hand as the owner (idempotent), with the agent role name as a psql variable:
--   docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v agent_user=cve_agent -f -' < db/migrations/006_decisions.sql

ALTER TABLE cve.finding_events ALTER COLUMN run_id DROP NOT NULL;
ALTER TABLE cve.finding_events ADD COLUMN IF NOT EXISTS actor text;
ALTER TABLE cve.finding_events ADD COLUMN IF NOT EXISTS rationale jsonb;
ALTER TABLE cve.finding_events ADD COLUMN IF NOT EXISTS valid_until date;

-- 005 declared its checks inline; these are the names Postgres gave them (pg_constraint).
ALTER TABLE cve.finding_events DROP CONSTRAINT IF EXISTS finding_events_event_check;
ALTER TABLE cve.finding_events DROP CONSTRAINT IF EXISTS finding_events_reason_check;
-- the named checks below, so a second run replaces them
ALTER TABLE cve.finding_events DROP CONSTRAINT IF EXISTS finding_events_event_kind;
ALTER TABLE cve.finding_events DROP CONSTRAINT IF EXISTS finding_events_reason_kind;
ALTER TABLE cve.finding_events DROP CONSTRAINT IF EXISTS finding_events_kind_shape;

ALTER TABLE cve.finding_events ADD CONSTRAINT finding_events_event_kind
    CHECK (event IN ('retired', 'reopened', 'decision'));
ALTER TABLE cve.finding_events ADD CONSTRAINT finding_events_reason_kind
    CHECK (reason IN ('not_affected', 'needs_review', 'host_removed', 'affected_again',
                      'risk_accepted', 'acceptance_revoked'));
ALTER TABLE cve.finding_events ADD CONSTRAINT finding_events_kind_shape CHECK (
    CASE WHEN event IN ('retired', 'reopened') THEN
             run_id IS NOT NULL AND actor IS NULL AND rationale IS NULL AND valid_until IS NULL
             AND reason IN ('not_affected', 'needs_review', 'host_removed', 'affected_again')
         WHEN event = 'decision' THEN
             run_id IS NULL AND actor IS NOT NULL AND rationale IS NOT NULL
             AND ((reason = 'risk_accepted' AND valid_until IS NOT NULL)
               OR (reason = 'acceptance_revoked' AND valid_until IS NULL))
         ELSE false
    END
);

-- Same signature and return type as 005 (cve.current_findings depends on it). Only change:
-- last_event reads state events only, so a decision never opens or retires a pair.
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
           AND e.event IN ('retired', 'reopened')   -- state events only (006)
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

-- The latest decision event per pair (acceptance or revocation).
CREATE OR REPLACE VIEW cve.current_decisions AS
    SELECT DISTINCT ON (e.cve_id, e.host_id)
           e.id, e.cve_id, e.host_id, e.reason, e.actor, e.rationale, e.valid_until, e.created_at
      FROM cve.finding_events e
     WHERE e.event = 'decision'
     ORDER BY e.cve_id, e.host_id, e.id DESC;

SELECT format('GRANT SELECT ON cve.current_decisions TO %I', :'agent_user') \gexec
