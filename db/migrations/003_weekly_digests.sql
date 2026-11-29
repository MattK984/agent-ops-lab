-- Weekly CVE digest (Q-2.1-05, step 3): one row per sent (or attempted) weekly digest.
-- The daily digests in cve.digests belong to one run; the weekly one spans several runs,
-- so it gets its own table. Same rule as cve.digests: the agent may insert and set
-- delivered_at, nothing else (no UPDATE of the markdown, no DELETE).
--
-- Apply by hand as the owner (idempotent), with the agent role name as a psql variable:
--   docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v agent_user=cve_agent -f -' < db/migrations/003_weekly_digests.sql

CREATE TABLE IF NOT EXISTS cve.weekly_digests (
    id              bigserial PRIMARY KEY,
    week_start      timestamptz NOT NULL,
    week_end        timestamptz NOT NULL,
    markdown        text NOT NULL,
    stats           jsonb NOT NULL DEFAULT '{}'::jsonb,
    delivered_at    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CHECK (week_end > week_start)
);
CREATE INDEX IF NOT EXISTS weekly_digests_week_idx ON cve.weekly_digests (week_end);

-- Week-window queries over the append-only tables
CREATE INDEX IF NOT EXISTS analyses_created_idx ON cve.analyses (created_at);
CREATE INDEX IF NOT EXISTS runs_started_idx ON cve.runs (started_at);

SELECT format('GRANT SELECT, INSERT, UPDATE (delivered_at) ON cve.weekly_digests TO %I', :'agent_user') \gexec
SELECT format('GRANT USAGE ON SEQUENCE cve.weekly_digests_id_seq TO %I', :'agent_user') \gexec
