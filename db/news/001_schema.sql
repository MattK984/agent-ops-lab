-- News digest (PROJ-14): schema `news` in its own database (NEWS_DB, default agent_ops_news).
--
-- Not in db/migrations on purpose: ops/create-estate-db.sh and CI apply every file there to each
-- estate database. Applied with 002_role.sql by ops/create-news-db.sh, as the owner. Idempotent.
-- See docs/news-digest/README.md.

CREATE SCHEMA IF NOT EXISTS news;

CREATE TABLE IF NOT EXISTS news.runs (
    id              bigserial PRIMARY KEY,
    job             text NOT NULL CHECK (job IN ('collect', 'weekly')),
    status          text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'ok', 'failed')),
    started_at      timestamptz NOT NULL,
    finished_at     timestamptz,
    error           text,
    trace_id        text                          -- LangSmith trace of a weekly run
);

-- One row per source and run
CREATE TABLE IF NOT EXISTS news.fetches (
    id              bigserial PRIMARY KEY,
    run_id          bigint NOT NULL REFERENCES news.runs(id),
    source          text NOT NULL,
    fetched_at      timestamptz NOT NULL,
    ok              boolean NOT NULL,
    http_status     integer,
    items_read      integer NOT NULL DEFAULT 0,
    items_new       integer NOT NULL DEFAULT 0,
    error_type      text,
    UNIQUE (run_id, source),
    CHECK (ok = (error_type IS NULL))
);
CREATE INDEX IF NOT EXISTS fetches_source_idx ON news.fetches (source, id);

-- Feed items. Title and excerpt are third-party text (untrusted).
CREATE TABLE IF NOT EXISTS news.items (
    id              bigserial PRIMARY KEY,
    run_id          bigint NOT NULL REFERENCES news.runs(id),
    source          text NOT NULL,
    title           text NOT NULL,
    url             text NOT NULL,
    url_key         text NOT NULL UNIQUE,         -- a known article is never stored twice
    published_at    timestamptz NOT NULL,         -- the fetch time if the feed had no readable date
    excerpt         text NOT NULL,
    cves            text[] NOT NULL DEFAULT '{}',
    first_seen_at   timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS items_first_seen_idx ON news.items (first_seen_at);

-- Every model answer with the guard's verdict, append-only. Failed calls have no answer.
CREATE TABLE IF NOT EXISTS news.assessments (
    id              bigserial PRIMARY KEY,
    run_id          bigint NOT NULL REFERENCES news.runs(id),
    item_id         bigint NOT NULL REFERENCES news.items(id),
    model           text NOT NULL,
    prompt_version  text NOT NULL,
    answer          jsonb,                        -- raw model answer, also if rejected (audit only)
    guard_result    text NOT NULL CHECK (guard_result IN ('passed', 'rejected', 'failed')),
    reasons         text[] NOT NULL DEFAULT '{}',
    input_tokens    integer NOT NULL DEFAULT 0,
    output_tokens   integer NOT NULL DEFAULT 0,
    trace_id        text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (run_id, item_id)
);

CREATE OR REPLACE FUNCTION news.block_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'news.% is append-only (% blocked)', TG_TABLE_NAME, TG_OP;
END;
$$;

DROP TRIGGER IF EXISTS assessments_append_only ON news.assessments;
CREATE TRIGGER assessments_append_only
    BEFORE UPDATE OR DELETE ON news.assessments
    FOR EACH ROW EXECUTE FUNCTION news.block_mutation();

-- One digest per ISO week (Europe/Berlin) of its window end
CREATE TABLE IF NOT EXISTS news.digests (
    id              bigserial PRIMARY KEY,
    run_id          bigint NOT NULL REFERENCES news.runs(id),
    iso_year        integer NOT NULL,
    iso_week        integer NOT NULL CHECK (iso_week BETWEEN 1 AND 53),
    window_start    timestamptz NOT NULL,
    window_end      timestamptz NOT NULL,
    counts          jsonb NOT NULL DEFAULT '{}'::jsonb,
    markdown        text NOT NULL,
    cost_usd        numeric(10, 6),               -- NULL = no price set, not free
    trace_id        text,
    delivered_at    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (iso_year, iso_week),
    CHECK (window_end > window_start)
);

-- What the digest shows of which item, and why
CREATE TABLE IF NOT EXISTS news.digest_items (
    digest_id       bigint NOT NULL REFERENCES news.digests(id),
    item_id         bigint NOT NULL REFERENCES news.items(id),
    position        integer NOT NULL,
    reason          text NOT NULL CHECK (reason IN ('kev', 'rated', 'not_rated', 'same_story')),
    placement       text NOT NULL CHECK (placement IN ('message', 'file')),
    assessment_id   bigint REFERENCES news.assessments(id),
    PRIMARY KEY (digest_id, item_id)
);

-- Outbox: same columns and states as cve.notifications (db/migrations/004_notifications.sql)
CREATE TABLE IF NOT EXISTS news.notifications (
    id               bigserial PRIMARY KEY,
    kind             text NOT NULL CHECK (kind IN ('weekly')),
    ref_ids          bigint[] NOT NULL,          -- news.digests id
    caption          text NOT NULL,              -- the HTML message
    filename         text NOT NULL,
    document         text NOT NULL,              -- the full markdown digest
    status           text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
    attempts         integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error       text,                       -- NotifyError text, never contains the bot token
    message_id       bigint,                     -- Telegram message_id once sent
    created_at       timestamptz NOT NULL DEFAULT now(),
    last_attempt_at  timestamptz,
    sent_at          timestamptz,
    reported_at      timestamptz,                -- a failed row was named in a later digest
    CHECK (status <> 'sent' OR message_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS notifications_open_idx ON news.notifications (id) WHERE status <> 'sent';
