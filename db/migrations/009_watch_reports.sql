-- Weekly watch report (PROJ-24, Q-2.5-01): one row per report of `python -m cve_triage.watch`.
--
--   cve.watch_reports        NEW table: the window, the file, the number of problems, and in `stats` the keys of the
--                            problems and the numbers. Same rule as cve.weekly_digests: the agent may insert and
--                            set delivered_at, nothing else (no other UPDATE, no DELETE).
--   cve.notifications        accepts the kind `watch` (ref_ids: the id in cve.watch_reports).
--
-- Needed in the database that the jobs use, before the first watch. The other jobs run with and without it.
-- Applying 004 again afterwards keeps the kind `watch`. What the report says: docs/watch.md
--
-- Apply by hand as the owner (idempotent), with the agent role name as a psql variable:
--   docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v agent_user=cve_agent -f -' < db/migrations/009_watch_reports.sql

CREATE TABLE IF NOT EXISTS cve.watch_reports (
    id            bigserial PRIMARY KEY,
    window_start  timestamptz NOT NULL,
    window_end    timestamptz NOT NULL,
    markdown      text NOT NULL,
    stats         jsonb NOT NULL DEFAULT '{}'::jsonb,
    problems      integer NOT NULL CHECK (problems >= 0),
    delivered_at  timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CHECK (window_end > window_start)
);

ALTER TABLE cve.notifications DROP CONSTRAINT IF EXISTS notifications_kind_check;
ALTER TABLE cve.notifications ADD CONSTRAINT notifications_kind_check CHECK (kind IN ('daily', 'weekly', 'watch'));

SELECT format('GRANT SELECT, INSERT, UPDATE (delivered_at) ON cve.watch_reports TO %I', :'agent_user') \gexec
SELECT format('GRANT USAGE ON SEQUENCE cve.watch_reports_id_seq TO %I', :'agent_user') \gexec
