-- Changes to old risk decisions become visible (PROJ-28, Q-2.6-04 part 2).
--
--   cve.decision_ledger      NEW table: one record per risk decision, and per `retired` / `reopened` event of a pair that
--                            has one. Each record holds a hash of its content and of the record before it. Append-only
--                            for everybody, and no role may insert: only the trigger below does.
--   cve.ledger_source        NEW view: the one definition of what belongs in the ledger, with the content as one text
--   cve.ledger_add(ids)      adds the records. Only the trigger and this file call it
--   finding_events_ledger    NEW trigger on cve.finding_events: writes the record in the transaction of the event. If
--                            that fails, the event is not stored either. It never repairs the ledger
--
-- Decisions that exist already are taken in as they are today, and only into an empty ledger. Applied again, this file
-- adds nothing, also when a record is missing.
-- The agent role may read the ledger and the view, cve_risk_owner neither. The jobs run with and without this file.
-- 002 takes the agent's right to read the ledger away and 008 does not give it back: apply this file again after 008.
-- Checked by `python -m cve_triage.ledger verify`. See docs/cve-triage/ledger.md.
--
-- Apply by hand as the owner (idempotent), with the agent role name as a psql variable. --single-transaction is needed: an
-- event written between the trigger and the last step would fill the ledger first, and the old decisions stay out.
--   docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 --single-transaction -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v agent_user=cve_agent -f -' < db/migrations/010_decision_ledger.sql

CREATE TABLE IF NOT EXISTS cve.decision_ledger (
    seq          bigint PRIMARY KEY CHECK (seq > 0),
    event_id     bigint NOT NULL UNIQUE,
    content      text NOT NULL,
    recorded_at  text NOT NULL,
    prev_hash    text NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    hash         text NOT NULL UNIQUE CHECK (hash ~ '^[0-9a-f]{64}$')
);

DROP TRIGGER IF EXISTS decision_ledger_append_only ON cve.decision_ledger;
CREATE TRIGGER decision_ledger_append_only
    BEFORE UPDATE OR DELETE ON cve.decision_ledger
    FOR EACH ROW EXECUTE FUNCTION cve.block_mutation();
DROP TRIGGER IF EXISTS decision_ledger_no_truncate ON cve.decision_ledger;
CREATE TRIGGER decision_ledger_no_truncate
    BEFORE TRUNCATE ON cve.decision_ledger
    FOR EACH STATEMENT EXECUTE FUNCTION cve.block_mutation();

CREATE OR REPLACE FUNCTION cve.utc_text(t timestamptz) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT to_char(t AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
$$;

-- The events that belong in the ledger, each with its content as one text.
CREATE OR REPLACE VIEW cve.ledger_source AS
    SELECT e.id AS event_id,
           jsonb_build_object(
               'id', e.id, 'run_id', e.run_id, 'cve_id', e.cve_id, 'host_id', e.host_id,
               'event', e.event, 'reason', e.reason, 'detail', e.detail, 'actor', e.actor,
               'rationale', e.rationale, 'valid_until', to_char(e.valid_until, 'YYYY-MM-DD'),
               'recorded_by', e.recorded_by, 'created_at', cve.utc_text(e.created_at))::text AS content
      FROM cve.finding_events e
     WHERE e.reason IN ('risk_accepted', 'acceptance_revoked')
        OR (e.event IN ('retired', 'reopened')
            AND EXISTS (SELECT 1 FROM cve.finding_events d
                         WHERE d.cve_id = e.cve_id AND d.host_id = e.host_id
                           AND d.reason IN ('risk_accepted', 'acceptance_revoked')));

-- Adds one record per event id, in the order of the ids. Only the trigger and this file call it.
CREATE OR REPLACE FUNCTION cve.ledger_add(event_ids bigint[]) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    s record;
    last_seq bigint;
    last_hash text;
    at text;
    added integer := 0;
BEGIN
    SELECT l.seq, l.hash INTO last_seq, last_hash FROM cve.decision_ledger l ORDER BY l.seq DESC LIMIT 1;
    last_seq := coalesce(last_seq, 0);
    last_hash := coalesce(last_hash, repeat('0', 64));
    FOR s IN SELECT x.event_id, x.content FROM cve.ledger_source x
              WHERE x.event_id = ANY (event_ids) ORDER BY x.event_id
    LOOP
        last_seq := last_seq + 1;
        at := cve.utc_text(clock_timestamp());
        INSERT INTO cve.decision_ledger (seq, event_id, content, recorded_at, prev_hash, hash)
        VALUES (last_seq, s.event_id, s.content, at, last_hash,
                encode(sha256(convert_to(concat_ws(E'\n', 'ledger-v1', last_seq, s.event_id, at, last_hash, s.content), 'UTF8')), 'hex'))
        RETURNING hash INTO last_hash;
        added := added + 1;
    END LOOP;
    RETURN added;
END;
$$;

-- The new events of this statement, and for the FIRST risk decision of a pair also its older state events.
-- Any other event without a record stays without one, so that verify keeps finding it: never repair here.
CREATE OR REPLACE FUNCTION cve.ledger_after_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- one writer at a time; held until the end of the transaction
    PERFORM pg_advisory_xact_lock(hashtextextended('cve.decision_ledger', 0));
    PERFORM cve.ledger_add(ARRAY(
        SELECT n.id FROM new_events n
        UNION
        SELECT e.id
          FROM new_events n
          JOIN cve.finding_events e ON e.cve_id = n.cve_id AND e.host_id = n.host_id
         WHERE n.reason IN ('risk_accepted', 'acceptance_revoked')
           AND e.event IN ('retired', 'reopened')
           AND NOT EXISTS (SELECT 1 FROM cve.decision_ledger l WHERE l.event_id = e.id)
           AND NOT EXISTS (SELECT 1 FROM cve.finding_events d
                            WHERE d.cve_id = n.cve_id AND d.host_id = n.host_id
                              AND d.reason IN ('risk_accepted', 'acceptance_revoked')
                              AND d.id NOT IN (SELECT id FROM new_events))));
    RETURN NULL;
END;
$$;
DROP TRIGGER IF EXISTS finding_events_ledger ON cve.finding_events;
CREATE TRIGGER finding_events_ledger
    AFTER INSERT ON cve.finding_events
    REFERENCING NEW TABLE AS new_events
    FOR EACH STATEMENT EXECUTE FUNCTION cve.ledger_after_event();

REVOKE ALL ON FUNCTION cve.ledger_add(bigint[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION cve.ledger_after_event() FROM PUBLIC;

-- Decisions from before this file: only into an empty ledger. Applied again, this adds nothing.
SELECT cve.ledger_add(ARRAY(SELECT event_id FROM cve.ledger_source))
 WHERE NOT EXISTS (SELECT 1 FROM cve.decision_ledger);

SELECT format('GRANT SELECT ON cve.decision_ledger, cve.ledger_source TO %I', :'agent_user') \gexec
