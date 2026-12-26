-- Document intake: schema `intake` in its own database. Applied by db/apply.sh as the owner, with every
-- start of the demo. Idempotent. It knows no word of a pack; `by_hand` belongs to the engine.

CREATE SCHEMA IF NOT EXISTS intake;

-- Every document once. The text comes from outside and is never trusted.
CREATE TABLE IF NOT EXISTS intake.documents (
    sha256          text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),   -- of the raw bytes
    name            text NOT NULL,
    body            text NOT NULL,
    read_at         timestamptz NOT NULL
);

-- Files that broke a rule of the folder. The same name with the same reason is stored once.
CREATE TABLE IF NOT EXISTS intake.refused_files (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name            text NOT NULL,
    reason          text NOT NULL,
    seen_at         timestamptz NOT NULL,
    UNIQUE (name, reason)
);

CREATE TABLE IF NOT EXISTS intake.proposals (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    document_sha256 text NOT NULL UNIQUE REFERENCES intake.documents(sha256),
    created_at      timestamptz NOT NULL,         -- real time
    clock           timestamptz NOT NULL,         -- what the rules took as "now"
    answer          jsonb,                        -- as it came, also if rejected (for the audit only)
    source          text,                         -- by_hand (a person wrote the answer) or a model name
    guard_result    text NOT NULL CHECK (guard_result IN ('passed', 'rejected', 'no_answer')),
    guard_reasons   text[] NOT NULL DEFAULT '{}',
    facts           jsonb NOT NULL,
    next_step       text NOT NULL,                -- by_hand, or a step of the pack
    draft           text,
    hash            text NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),  -- document hash, facts, step, draft
    prompt_version  text,
    input_tokens    integer CHECK (input_tokens >= 0),    -- NULL: no model was called
    output_tokens   integer CHECK (output_tokens >= 0),
    trace_id        text,
    CHECK (guard_result = 'passed' OR next_step = 'by_hand'),
    CHECK ((next_step = 'by_hand') = (draft IS NULL)),
    UNIQUE (id, hash)
);

-- One decision per proposal. The pair (id, hash) must exist, so a wrong hash can't be stored.
CREATE TABLE IF NOT EXISTS intake.decisions (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    proposal_id     bigint NOT NULL UNIQUE,
    proposal_hash   text NOT NULL,
    verdict         text NOT NULL CHECK (verdict IN ('approve', 'reject', 'take_over')),
    decided_by      text NOT NULL CHECK (btrim(decided_by) <> ''),
    reason          text,
    decided_at      timestamptz NOT NULL,
    CHECK (verdict <> 'reject' OR btrim(coalesce(reason, '')) <> ''),
    FOREIGN KEY (proposal_id, proposal_hash) REFERENCES intake.proposals (id, hash)
);

CREATE TABLE IF NOT EXISTS intake.releases (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    proposal_id     bigint NOT NULL UNIQUE,
    proposal_hash   text NOT NULL,
    released_at     timestamptz NOT NULL,
    FOREIGN KEY (proposal_id, proposal_hash) REFERENCES intake.proposals (id, hash)
);

-- Refused decisions, with the reason
CREATE TABLE IF NOT EXISTS intake.events (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    proposal_id     bigint REFERENCES intake.proposals(id),   -- NULL: there is no such proposal
    verdict         text NOT NULL,
    decided_by      text NOT NULL,
    problem         text NOT NULL,
    created_at      timestamptz NOT NULL
);

-- ---------------------------------------------------------------- append-only

CREATE OR REPLACE FUNCTION intake.block_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'intake.% is append-only (% blocked)', TG_TABLE_NAME, TG_OP;
END;
$$;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['documents', 'refused_files', 'proposals', 'decisions', 'releases', 'events']
    LOOP
        EXECUTE format('CREATE OR REPLACE TRIGGER append_only BEFORE UPDATE OR DELETE ON intake.%I '
                       'FOR EACH ROW EXECUTE FUNCTION intake.block_mutation()', t);
        -- a row trigger does not fire for TRUNCATE
        EXECUTE format('CREATE OR REPLACE TRIGGER no_truncate BEFORE TRUNCATE ON intake.%I '
                       'FOR EACH STATEMENT EXECUTE FUNCTION intake.block_mutation()', t);
    END LOOP;
END;
$$;

-- ---------------------------------------------------------------- which decision fits which step

CREATE OR REPLACE FUNCTION intake.verdict_fits_step() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE step text;
BEGIN
    SELECT p.next_step INTO step FROM intake.proposals p WHERE p.id = NEW.proposal_id;
    IF (step = 'by_hand') <> (NEW.verdict = 'take_over') THEN
        RAISE EXCEPTION 'decision on proposal % refused: % does not fit its step', NEW.proposal_id, NEW.verdict;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER verdict_fits_step
    BEFORE INSERT ON intake.decisions
    FOR EACH ROW EXECUTE FUNCTION intake.verdict_fits_step();

-- ---------------------------------------------------------------- no release without an approval

CREATE OR REPLACE FUNCTION intake.require_approval() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    -- A second lock: by_hand can't be approved, and has no draft either
    IF EXISTS (SELECT 1 FROM intake.proposals p
                WHERE p.id = NEW.proposal_id AND p.next_step = 'by_hand') THEN
        RAISE EXCEPTION 'release of proposal % refused: by_hand has nothing to release', NEW.proposal_id;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM intake.decisions d
                    WHERE d.proposal_id = NEW.proposal_id
                      AND d.proposal_hash = NEW.proposal_hash
                      AND d.verdict = 'approve') THEN
        RAISE EXCEPTION 'release of proposal % refused: no matching approval', NEW.proposal_id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER require_approval
    BEFORE INSERT ON intake.releases
    FOR EACH ROW EXECUTE FUNCTION intake.require_approval();
