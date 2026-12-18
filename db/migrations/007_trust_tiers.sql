-- Trust tiers for recall and approvals (PROJ-9, Q-2.4-08).
--
--   cve.finding_events       gains the decision reason `analysis_approved` (an approval): run_id NULL,
--                            actor and rationale set, valid_until NULL, rationale has `analysis_id`.
--                            Everything 006 allowed or refused stays the same.
--   cve.current_decisions    same columns; reads only risk reasons (risk_accepted, acceptance_revoked),
--                            so an approval never hides a risk acceptance
--   cve.analysis_tiers       NEW view (analysis_id, tier, approval_event_id): the derived trust tier of
--                            every analysis: approved | source (model = 'rule-only') | unconfirmed.
--                            Recall reads it; the agent role gets SELECT.
--
-- The table stays append-only (005 triggers) and the agent keeps SELECT, INSERT and the sequence.
-- Written by `python -m cve_triage.decide approve`, read by recall and `python -m cve_triage.explain`.
-- See docs/cve-triage/trust.md.
--
-- Apply by hand as the owner (idempotent), with the agent role name as a psql variable:
--   docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v agent_user=cve_agent -f -' < db/migrations/007_trust_tiers.sql

-- 006 named these checks (pg_constraint: finding_events_reason_kind, finding_events_kind_shape).
ALTER TABLE cve.finding_events DROP CONSTRAINT IF EXISTS finding_events_reason_kind;
ALTER TABLE cve.finding_events DROP CONSTRAINT IF EXISTS finding_events_kind_shape;

ALTER TABLE cve.finding_events ADD CONSTRAINT finding_events_reason_kind
    CHECK (reason IN ('not_affected', 'needs_review', 'host_removed', 'affected_again',
                      'risk_accepted', 'acceptance_revoked', 'analysis_approved'));
ALTER TABLE cve.finding_events ADD CONSTRAINT finding_events_kind_shape CHECK (
    CASE WHEN event IN ('retired', 'reopened') THEN
             run_id IS NOT NULL AND actor IS NULL AND rationale IS NULL AND valid_until IS NULL
             AND reason IN ('not_affected', 'needs_review', 'host_removed', 'affected_again')
         WHEN event = 'decision' THEN
             run_id IS NULL AND actor IS NOT NULL AND rationale IS NOT NULL
             AND ((reason = 'risk_accepted' AND valid_until IS NOT NULL)
               OR (reason = 'acceptance_revoked' AND valid_until IS NULL)
               OR (reason = 'analysis_approved' AND valid_until IS NULL
                   AND rationale ? 'analysis_id'))
         ELSE false
    END
);

-- Same columns as 006. Only change: risk reasons only (the same masking trap 006 fixed for
-- findings_as_of: a newer approval must not hide an acceptance).
CREATE OR REPLACE VIEW cve.current_decisions AS
    SELECT DISTINCT ON (e.cve_id, e.host_id)
           e.id, e.cve_id, e.host_id, e.reason, e.actor, e.rationale, e.valid_until, e.created_at
      FROM cve.finding_events e
     WHERE e.event = 'decision'
       AND e.reason IN ('risk_accepted', 'acceptance_revoked')
     ORDER BY e.cve_id, e.host_id, e.id DESC;

-- Approvals by analysis id (the tier view and recall look them up per analysis)
CREATE INDEX IF NOT EXISTS finding_events_approved_analysis
    ON cve.finding_events (((rationale->>'analysis_id')::bigint))
    WHERE event = 'decision' AND reason = 'analysis_approved';

-- The trust tier of every analysis, derived and never stored. The first approval naming an
-- analysis is its approval_event_id (decide refuses a second one).
CREATE OR REPLACE VIEW cve.analysis_tiers AS
    SELECT a.id AS analysis_id,
           CASE WHEN ap.id IS NOT NULL THEN 'approved'
                WHEN a.model = 'rule-only' THEN 'source'
                ELSE 'unconfirmed' END AS tier,
           ap.id AS approval_event_id
      FROM cve.analyses a
      LEFT JOIN LATERAL (
          SELECT e.id FROM cve.finding_events e
           WHERE e.event = 'decision' AND e.reason = 'analysis_approved'
             AND (e.rationale->>'analysis_id')::bigint = a.id
           ORDER BY e.id LIMIT 1) ap ON true;

SELECT format('GRANT SELECT ON cve.current_decisions TO %I', :'agent_user') \gexec
SELECT format('GRANT SELECT ON cve.analysis_tiers TO %I', :'agent_user') \gexec
