-- Notification outbox (Q-2.1-09, review #1): every daily alert and weekly digest is stored here
-- BEFORE it is sent, so a failed Telegram send can be retried from the stored text (no model call)
-- instead of turning into "no new P1" the next morning.
--
--   status   pending -> sent     (Telegram message_id recorded)
--            pending -> failed   (after 2 failed attempts; the next alert names it, then reported_at is set)
--
-- What was (or will be) sent is fixed once written: the agent may INSERT and update only the
-- delivery bookkeeping columns, never caption/document, and may not DELETE.
--
-- Apply by hand as the owner (idempotent), with the agent role name as a psql variable:
--   docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v agent_user=cve_agent -f -' < db/migrations/004_notifications.sql

CREATE TABLE IF NOT EXISTS cve.notifications (
    id               bigserial PRIMARY KEY,
    kind             text NOT NULL CHECK (kind IN ('daily', 'weekly')),
    ref_ids          bigint[] NOT NULL,          -- daily: cve.runs ids · weekly: cve.weekly_digests id
    caption          text NOT NULL,              -- HTML alert; sent as message + file if over 1024 chars
    filename         text NOT NULL,
    document         text NOT NULL,              -- the markdown digest attached to the alert
    status           text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
    attempts         integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error       text,                       -- NotifyError text, never contains the bot token
    message_id       bigint,                     -- Telegram message_id of the alert once sent
    created_at       timestamptz NOT NULL DEFAULT now(),
    last_attempt_at  timestamptz,
    sent_at          timestamptz,
    reported_at      timestamptz,                -- a failed row was named in a later alert
    CHECK (status <> 'sent' OR message_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS notifications_open_idx ON cve.notifications (id) WHERE status <> 'sent';

SELECT format('GRANT SELECT, INSERT, UPDATE (status, attempts, last_error, message_id, last_attempt_at, '
              'sent_at, reported_at) ON cve.notifications TO %I', :'agent_user') \gexec
SELECT format('GRANT USAGE ON SEQUENCE cve.notifications_id_seq TO %I', :'agent_user') \gexec
