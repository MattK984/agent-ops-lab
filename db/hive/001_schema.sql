-- Shared memory (PROJ-16): schema `hive` in its own database (HIVE_DB, default agent_ops_hive).
--
-- Not in db/migrations on purpose: ops/create-estate-db.sh and CI apply every file there to each
-- estate database. Applied with 002_roles.sql by ops/create-hive-db.sh, as the owner. Idempotent.
-- See docs/hive/README.md.

CREATE SCHEMA IF NOT EXISTS hive;

-- One row per sync
CREATE TABLE IF NOT EXISTS hive.runs (
    id              bigserial PRIMARY KEY,
    status          text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'ok', 'failed')),
    started_at      timestamptz NOT NULL,
    finished_at     timestamptz,
    sources         jsonb NOT NULL DEFAULT '{}'::jsonb,   -- per source: ok, read, new, error
    consistency     text NOT NULL DEFAULT 'not run' CHECK (consistency IN ('not run', 'passed', 'failed')),
    error           text
);

CREATE TABLE IF NOT EXISTS hive.entities (
    kind            text NOT NULL CHECK (kind IN ('asset', 'cve', 'supplier', 'document', 'news_item')),
    key             text NOT NULL CHECK (key <> ''),
    name            text NOT NULL,                -- can be third-party text (untrusted)
    first_seen_at   timestamptz NOT NULL,
    PRIMARY KEY (kind, key)
);

-- Every statement with its source. A changed source row adds a fact; the old one stays.
CREATE TABLE IF NOT EXISTS hive.facts (
    id              bigserial PRIMARY KEY,
    subject_kind    text NOT NULL,
    subject_key     text NOT NULL,
    predicate       text NOT NULL,
    object_kind     text,                         -- empty for a plain property
    object_key      text,
    value           jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(value) = 'object'),
    origin          text NOT NULL CHECK (origin IN ('code', 'model', 'person')),
    valid_from      timestamptz,                  -- true in the plant since / until; empty = not stated
    valid_until     timestamptz,
    known_at        timestamptz NOT NULL,         -- when the source system recorded it
    loaded_at       timestamptz NOT NULL,         -- when the memory loaded it
    source_system   text NOT NULL,
    source_ref      text NOT NULL,                -- e.g. cve.analyses#1174
    content_hash    text NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    CHECK ((object_kind IS NULL) = (object_key IS NULL)),
    UNIQUE (source_system, source_ref, content_hash),
    FOREIGN KEY (subject_kind, subject_key) REFERENCES hive.entities (kind, key),
    FOREIGN KEY (object_kind, object_key) REFERENCES hive.entities (kind, key)
);
CREATE INDEX IF NOT EXISTS facts_known_idx ON hive.facts (known_at);

-- ---------------------------------------------------------------- append-only

CREATE OR REPLACE FUNCTION hive.block_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'hive.% is append-only (% blocked)', TG_TABLE_NAME, TG_OP;
END;
$$;

DROP TRIGGER IF EXISTS append_only ON hive.facts;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON hive.facts
    FOR EACH ROW EXECUTE FUNCTION hive.block_mutation();
-- a row trigger does not fire for TRUNCATE
DROP TRIGGER IF EXISTS no_truncate ON hive.facts;
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON hive.facts
    FOR EACH STATEMENT EXECUTE FUNCTION hive.block_mutation();

-- ---------------------------------------------------------------- reading
-- hive/src/hive/memory.py has the same two rules for the sample and the dry run;
-- hive/tests/test_db_pg.py compares them on the whole sample.

-- Every fact known at that time, also older ones, with its trust tier at that time (never stored).
CREATE OR REPLACE FUNCTION hive.facts_known(known timestamptz)
RETURNS TABLE (
    id bigint, subject_kind text, subject_key text, predicate text, object_kind text, object_key text,
    value jsonb, origin text, valid_from timestamptz, valid_until timestamptz, known_at timestamptz,
    loaded_at timestamptz, source_system text, source_ref text, tier text
)
LANGUAGE sql STABLE SECURITY INVOKER AS $$
    WITH approved AS (
        SELECT CASE a.predicate
                    WHEN 'analysis_approved' THEN 'cve.analyses#' || (a.value->>'analysis_id')
                    ELSE 'docs.proposals#' || (a.value->>'proposal_id') END AS ref
          FROM hive.facts a
         WHERE a.known_at <= known
           AND (a.predicate = 'analysis_approved'
                OR (a.predicate = 'decided' AND a.value->>'decision' = 'approve'))
    )
    SELECT f.id, f.subject_kind, f.subject_key, f.predicate, f.object_kind, f.object_key,
           f.value, f.origin, f.valid_from, f.valid_until, f.known_at,
           f.loaded_at, f.source_system, f.source_ref,
           CASE WHEN f.origin = 'person' THEN 'approved'
                -- as in cve.analysis_tiers, an approval comes before the origin
                WHEN f.origin = 'code' AND f.predicate <> 'assessed_on' THEN 'source'
                -- a release exists only for an approved proposal
                WHEN f.predicate = 'access_granted' THEN 'approved'
                WHEN f.source_ref IN (SELECT ref FROM approved) THEN 'approved'
                WHEN f.origin = 'code' THEN 'source'
                ELSE 'unconfirmed' END
      FROM hive.facts f
     WHERE f.known_at <= known
$$;

-- The newest facts. One per subject, predicate and object, but
--   sent_by          one per document, so a new alias moves the document to the right supplier
--   access_granted   one per release and asset, so every released session stays visible
CREATE OR REPLACE FUNCTION hive.facts_as_of(known timestamptz)
RETURNS TABLE (
    id bigint, subject_kind text, subject_key text, predicate text, object_kind text, object_key text,
    value jsonb, origin text, valid_from timestamptz, valid_until timestamptz, known_at timestamptz,
    loaded_at timestamptz, source_system text, source_ref text, tier text
)
LANGUAGE sql STABLE SECURITY INVOKER AS $$
    SELECT DISTINCT ON (f.predicate, slot.a, slot.b, slot.c, slot.d)
           f.id, f.subject_kind, f.subject_key, f.predicate, f.object_kind, f.object_key,
           f.value, f.origin, f.valid_from, f.valid_until, f.known_at,
           f.loaded_at, f.source_system, f.source_ref, f.tier
      FROM hive.facts_known(known) f
     CROSS JOIN LATERAL (
         SELECT CASE WHEN f.predicate = 'access_granted' THEN f.source_ref ELSE f.subject_kind END,
                CASE WHEN f.predicate = 'access_granted' THEN '' ELSE f.subject_key END,
                CASE WHEN f.predicate = 'sent_by' THEN '' ELSE coalesce(f.object_kind, '') END,
                CASE WHEN f.predicate = 'sent_by' THEN '' ELSE coalesce(f.object_key, '') END
     ) slot(a, b, c, d)
     ORDER BY f.predicate, slot.a, slot.b, slot.c, slot.d,
              f.known_at DESC,
              coalesce(substring(f.source_ref FROM '#([0-9]{1,18})$')::bigint, 0) DESC,
              f.id DESC
$$;

-- clock_timestamp(), not now(): rows written in the same transaction count as well
CREATE OR REPLACE VIEW hive.current_facts AS
    SELECT * FROM hive.facts_as_of(clock_timestamp());
