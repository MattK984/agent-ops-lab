-- Document triage (PROJ-15): schema `docs` in its own database (DOCS_DB, default agent_ops_docs).
--
-- Not in db/migrations on purpose: ops/create-estate-db.sh and CI apply every file there to each
-- estate database. Applied with 002_roles.sql by ops/create-docs-db.sh, as the owner. Idempotent.
-- See docs/doc-triage/README.md.

CREATE SCHEMA IF NOT EXISTS docs;

CREATE TABLE IF NOT EXISTS docs.runs (
    id              bigserial PRIMARY KEY,
    status          text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'ok', 'failed')),
    started_at      timestamptz NOT NULL,
    finished_at     timestamptz,
    error           text,
    refused         jsonb NOT NULL DEFAULT '[]'::jsonb    -- files that broke a rule: name and reason
);

-- Every document once. The text is third-party text (untrusted).
CREATE TABLE IF NOT EXISTS docs.documents (
    sha256          text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),   -- of the raw bytes
    run_id          bigint NOT NULL REFERENCES docs.runs(id),
    file_name       text NOT NULL,
    body            text NOT NULL,
    read_at         timestamptz NOT NULL                                  -- the intake time
);

CREATE TABLE IF NOT EXISTS docs.proposals (
    id              bigserial PRIMARY KEY,
    document_sha256 text NOT NULL UNIQUE REFERENCES docs.documents(sha256),
    model           text NOT NULL,
    prompt_version  text NOT NULL,
    answer          jsonb,                        -- raw model answer, also if rejected (audit only)
    guard_result    text NOT NULL CHECK (guard_result IN ('passed', 'rejected', 'failed', 'off')),
    reasons         text[] NOT NULL DEFAULT '{}',
    facts           jsonb NOT NULL,
    next_step       text NOT NULL
                    CHECK (next_step IN ('manual', 'no_action', 'ticket', 'decline', 'ask', 'grant')),
    rule            text NOT NULL,
    draft           text NOT NULL,
    hash            text NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),  -- document hash, facts, step, draft
    input_tokens    integer NOT NULL DEFAULT 0,
    output_tokens   integer NOT NULL DEFAULT 0,
    trace_id        text,
    created_at      timestamptz NOT NULL,
    CHECK (guard_result = 'passed' OR next_step = 'manual'),
    UNIQUE (id, hash)
);

-- One decision per proposal. The pair (id, hash) must exist, so a wrong hash can't be stored.
CREATE TABLE IF NOT EXISTS docs.decisions (
    id               bigserial PRIMARY KEY,
    proposal_id      bigint NOT NULL UNIQUE,
    proposal_hash    text NOT NULL,
    verdict          text NOT NULL CHECK (verdict IN ('approve', 'reject')),
    telegram_user_id bigint NOT NULL,
    message_id       bigint NOT NULL,
    update_id        bigint NOT NULL UNIQUE,       -- a repeated update adds nothing
    decided_at       timestamptz NOT NULL,
    FOREIGN KEY (proposal_id, proposal_hash) REFERENCES docs.proposals (id, hash)
);

CREATE TABLE IF NOT EXISTS docs.releases (
    id              bigserial PRIMARY KEY,
    proposal_id     bigint NOT NULL UNIQUE,
    proposal_hash   text NOT NULL,
    released_at     timestamptz NOT NULL,
    FOREIGN KEY (proposal_id, proposal_hash) REFERENCES docs.proposals (id, hash)
);

-- Refused taps, the reason for a rejection, and what the approver has finished after a decision
CREATE TABLE IF NOT EXISTS docs.events (
    id              bigserial PRIMARY KEY,
    kind            text NOT NULL CHECK (kind IN ('tap_refused', 'reject_reason', 'draft_sent',
                                                  'message_edited', 'edit_given_up')),
    proposal_id     bigint REFERENCES docs.proposals(id),  -- NULL: the tap named no known proposal
    detail          jsonb NOT NULL DEFAULT '{}'::jsonb,
    update_id       bigint UNIQUE,
    created_at      timestamptz NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS events_once_idx ON docs.events (proposal_id, kind)
    WHERE kind <> 'tap_refused';

-- Outbox: stored with its proposal, sent afterwards
CREATE TABLE IF NOT EXISTS docs.notifications (
    id               bigserial PRIMARY KEY,
    proposal_id      bigint NOT NULL UNIQUE REFERENCES docs.proposals(id),
    message          text NOT NULL,              -- the HTML message
    status           text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
    attempts         integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error       text,                       -- never contains the bot token
    message_id       bigint,                     -- of the message with the buttons
    created_at       timestamptz NOT NULL,
    last_attempt_at  timestamptz,
    sent_at          timestamptz,
    CHECK (status <> 'sent' OR message_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS notifications_pending_idx ON docs.notifications (id) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS notifications_message_idx ON docs.notifications (message_id);

-- ---------------------------------------------------------------- append-only

CREATE OR REPLACE FUNCTION docs.block_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'docs.% is append-only (% blocked)', TG_TABLE_NAME, TG_OP;
END;
$$;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['documents', 'proposals', 'decisions', 'releases', 'events'] LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS append_only ON docs.%I', t);
        EXECUTE format('CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON docs.%I '
                       'FOR EACH ROW EXECUTE FUNCTION docs.block_mutation()', t);
        -- a row trigger does not fire for TRUNCATE
        EXECUTE format('DROP TRIGGER IF EXISTS no_truncate ON docs.%I', t);
        EXECUTE format('CREATE TRIGGER no_truncate BEFORE TRUNCATE ON docs.%I '
                       'FOR EACH STATEMENT EXECUTE FUNCTION docs.block_mutation()', t);
    END LOOP;
END;
$$;

-- ---------------------------------------------------------------- no release without an approval

CREATE OR REPLACE FUNCTION docs.require_approval() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM docs.decisions d
                    WHERE d.proposal_id = NEW.proposal_id
                      AND d.proposal_hash = NEW.proposal_hash
                      AND d.verdict = 'approve') THEN
        RAISE EXCEPTION 'release of proposal % refused: no matching approval', NEW.proposal_id;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS require_approval ON docs.releases;
CREATE TRIGGER require_approval
    BEFORE INSERT ON docs.releases
    FOR EACH ROW EXECUTE FUNCTION docs.require_approval();
