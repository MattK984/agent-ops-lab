import type { Db } from "@/db/client";
import type { ActionFacts, Judgement, Priority } from "@/lib/findings";
import type { Filter } from "@/lib/params";

/**
 * Every query of the pages. Rules (spec, section 2):
 * - "Open" is `status = 'open'` in cve.current_findings and nothing else.
 * - Text the guard rejected, model error text, run error text and actions with a URL are replaced
 *   here, in SQL, so they never leave the database. `evidence` is read by single key only.
 * - Never selected: langsmith_*, embedding, cves.raw, notifications.document / message_id / last_error.
 */

export interface Finding extends Judgement, ActionFacts {
  cveId: string;
  hostId: string;
  rulePriority: Priority;
  route: string;
  guardResult: "passed" | "corrected" | "rejected";
  cvss: number | null;
  kev: boolean;
  needsReview: boolean;
}

const REJECTED = "a.guard_result = 'rejected' OR a.evidence->>'model_error' IS NOT NULL";
const HAS_URL = `(a.recommended_action ~* '(https?://|www\\.)'
  OR jsonb_path_exists(a.evidence, '$.guard_reasons[*] ? (@ starts with "recommended_action contains a URL")'))`;

/** How an analysis `a` was judged; used for current findings and for the history. */
const JUDGEMENT = `
  coalesce(a.evidence->>'route', 'llm') AS route,
  a.rule_priority AS "rulePriority",
  a.final_priority AS "finalPriority",
  a.guard_result AS "guardResult",
  a.evidence->>'model_error' IS NOT NULL AS "hasModelError",
  CASE WHEN ${REJECTED} THEN NULL ELSE a.evidence->>'model_priority' END AS "modelPriority"`;

const FINDING = `
  f.cve_id AS "cveId", f.host_id AS "hostId", f.cvss, f.kev, f.needs_review AS "needsReview",
  ${JUDGEMENT},
  coalesce(${HAS_URL}, false) AS "actionWithheld",
  CASE WHEN ${REJECTED} OR ${HAS_URL} THEN NULL ELSE a.recommended_action END AS action`;

const FROM_CURRENT = "FROM cve.current_findings f JOIN cve.analyses a ON a.id = f.analysis_id";
/** The one order of findings. "C" keeps it the same on every database. */
const ORDER = `ORDER BY f.final_priority, f.kev DESC, f.cvss DESC NULLS LAST, f.host_id COLLATE "C", f.cve_id COLLATE "C"`;

export interface Count {
  hostId: string;
  priority: Priority;
  bundled: boolean;
  n: number;
}

export function openCounts(db: Db): Promise<Count[]> {
  return db.query<Count>(`
    SELECT host_id AS "hostId", final_priority AS priority, route = 'bundle' AS bundled, count(*)::int AS n
      FROM cve.current_findings WHERE status = 'open'
     GROUP BY 1, 2, 3 ORDER BY host_id COLLATE "C", 2, 3`);
}

export function firstOpenP1(db: Db, limit: number): Promise<Finding[]> {
  return db.query<Finding>(
    `SELECT ${FINDING} ${FROM_CURRENT}
      WHERE f.status = 'open' AND f.final_priority = 'P1' ${ORDER} LIMIT $1`,
    [limit],
  );
}

/** One page of an asset's open findings: one by one (all or one priority), or the bundled ones. */
export function openOnAsset(
  db: Db,
  hostId: string,
  filter: Filter | undefined,
  limit: number,
  offset: number,
): Promise<Finding[]> {
  return db.query<Finding>(
    `SELECT ${FINDING} ${FROM_CURRENT}
      WHERE f.status = 'open' AND f.host_id = $1 AND (f.route = 'bundle') = $2
        AND ($3::text IS NULL OR f.final_priority = $3) ${ORDER} LIMIT $4 OFFSET $5`,
    [hostId, filter === "bundle", filter === "bundle" ? null : (filter ?? null), limit, offset],
  );
}

export interface Place {
  hostId: string;
  priority: Priority;
  open: boolean;
}

/** The assets a flaw was ever assessed on. */
export function placesOf(db: Db, cveId: string): Promise<Place[]> {
  return db.query<Place>(
    `SELECT host_id AS "hostId", final_priority AS priority, status = 'open' AS open
       FROM cve.current_findings WHERE cve_id = $1 ORDER BY host_id COLLATE "C"`,
    [cveId],
  );
}

export interface EarlierCase {
  cveId: string;
  hostId: string;
  priority: string;
  tier: string | null;
}

export interface FindingDetail extends Finding {
  open: boolean;
  retiredAt: Date | null;
  retireReason: string | null;
  firstSeen: Date;
  vector: string | null;
  kevAdded: string | null;
  description: string | null;
  ruleReason: string | null;
  guardReasons: string[];
  rationale: string | null;
  model: string | null;
  promptVersion: string | null;
  tier: string;
  software: string[];
  earlierCases: EarlierCase[];
}

/** Guard reasons as stored, except those that quote what the model or the parser wrote. */
const GUARD_REASONS = `
  coalesce((SELECT jsonb_agg(CASE
      WHEN g.reason LIKE 'no usable model output%' THEN 'No usable model answer'
      WHEN a.guard_result = 'rejected'
        THEN regexp_replace(g.reason, '^(identity mismatch|invalid priority|mentions CVE ids that are not in the evidence).*$', '\\1')
      ELSE g.reason END ORDER BY g.at)
    FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(a.evidence->'guard_reasons') = 'array'
      THEN a.evidence->'guard_reasons' ELSE '[]' END) WITH ORDINALITY AS g(reason, at)), '[]')`;

const EARLIER_CASES = `
  coalesce((SELECT jsonb_agg(jsonb_build_object('cveId', e.item->>'cve_id', 'hostId', e.item->>'host_id',
      'priority', e.item->>'final_priority', 'tier', e.item->>'tier') ORDER BY e.at)
    FROM jsonb_array_elements(CASE WHEN jsonb_typeof(a.evidence->'recalled') = 'array'
      THEN a.evidence->'recalled' ELSE '[]' END) WITH ORDINALITY AS e(item, at)), '[]')`;

export async function findingDetail(db: Db, cveId: string, hostId: string): Promise<FindingDetail | null> {
  const rows = await db.query<FindingDetail>(
    `SELECT ${FINDING},
            f.status = 'open' AS open, f.retired_at AS "retiredAt", f.retire_reason AS "retireReason",
            (SELECT min(h.created_at) FROM cve.analyses h WHERE h.cve_id = f.cve_id AND h.host_id = f.host_id)
              AS "firstSeen",
            c.cvss_vector AS vector, to_char(c.kev_added, 'YYYY-MM-DD') AS "kevAdded", c.description,
            a.evidence->>'rule_reason' AS "ruleReason",
            ${GUARD_REASONS} AS "guardReasons",
            CASE WHEN f.route <> 'llm' OR ${REJECTED} THEN NULL ELSE a.rationale END AS rationale,
            a.model, a.prompt_version AS "promptVersion", t.tier,
            CASE WHEN jsonb_typeof(a.evidence->'cpes') = 'array' THEN a.evidence->'cpes' ELSE '[]' END AS software,
            ${EARLIER_CASES} AS "earlierCases"
       ${FROM_CURRENT}
       JOIN cve.cves c ON c.cve_id = f.cve_id
       JOIN cve.analysis_tiers t ON t.analysis_id = a.id
      WHERE f.cve_id = $1 AND f.host_id = $2`,
    [cveId, hostId],
  );
  return rows[0] ?? null;
}

export interface Assessment extends Judgement {
  id: number;
  runId: number;
  at: Date;
}

export function assessments(db: Db, cveId: string, hostId: string): Promise<Assessment[]> {
  return db.query<Assessment>(
    `SELECT a.id::float8 AS id, a.run_id::float8 AS "runId", a.created_at AS at, ${JUDGEMENT}
       FROM cve.analyses a WHERE a.cve_id = $1 AND a.host_id = $2 ORDER BY a.id DESC`,
    [cveId, hostId],
  );
}

export interface FindingEvent {
  id: number;
  at: Date;
  event: "retired" | "reopened" | "decision";
  reason: string;
  runId: number | null;
  actor: string | null;
  validUntil: string | null;
  synthetic: boolean;
  analysisId: string | null;
}

export function events(db: Db, cveId: string, hostId: string): Promise<FindingEvent[]> {
  return db.query<FindingEvent>(
    `SELECT id::float8 AS id, created_at AS at, event, reason, run_id::float8 AS "runId", actor,
            to_char(valid_until, 'YYYY-MM-DD') AS "validUntil",
            coalesce(rationale->>'synthetic' = 'true', false) AS synthetic,
            rationale->>'analysis_id' AS "analysisId"
       FROM cve.finding_events WHERE cve_id = $1 AND host_id = $2 ORDER BY id DESC`,
    [cveId, hostId],
  );
}

export interface RiskDecision {
  accepted: boolean;
  actor: string;
  at: Date;
  validUntil: string | null;
  options: string[];
  risk: string | null;
  note: string | null;
  synthetic: boolean;
}

export async function riskDecision(db: Db, cveId: string, hostId: string): Promise<RiskDecision | null> {
  const rows = await db.query<RiskDecision>(
    `SELECT reason = 'risk_accepted' AS accepted, actor, created_at AS at,
            to_char(valid_until, 'YYYY-MM-DD') AS "validUntil",
            CASE WHEN jsonb_typeof(rationale->'options') = 'array' THEN rationale->'options' ELSE '[]' END AS options,
            rationale->>'risk' AS risk, rationale->>'note' AS note,
            coalesce(rationale->>'synthetic' = 'true', false) AS synthetic
       FROM cve.current_decisions WHERE cve_id = $1 AND host_id = $2`,
    [cveId, hostId],
  );
  return rows[0] ?? null;
}

export interface Run {
  id: number;
  status: "running" | "ok" | "failed";
  startedAt: Date;
  finishedAt: Date | null;
  costUsd: number | null;
}

const RUN = `id::float8 AS id, status, started_at AS "startedAt", finished_at AS "finishedAt", cost_usd::float8 AS "costUsd"`;

export function newestRuns(db: Db, limit: number): Promise<Run[]> {
  return db.query<Run>(`SELECT ${RUN} FROM cve.runs ORDER BY id DESC LIMIT $1`, [limit]);
}

export async function runById(db: Db, id: number): Promise<Run | null> {
  const rows = await db.query<Run>(`SELECT ${RUN} FROM cve.runs WHERE id = $1`, [id]);
  return rows[0] ?? null;
}

/** When the data was last brought up to date: the finish time of the newest successful run. */
export async function dataTime(db: Db): Promise<Date | null> {
  const rows = await db.query<{ at: Date }>(
    "SELECT finished_at AS at FROM cve.runs WHERE status = 'ok' AND finished_at IS NOT NULL ORDER BY id DESC LIMIT 1",
  );
  return rows[0]?.at ?? null;
}

/** The digest of a run without its trace line. A quoted parser error is cut at the bracket. */
export async function digestOf(db: Db, runId: number): Promise<string | null> {
  const rows = await db.query<{ markdown: string }>(
    `SELECT regexp_replace(regexp_replace(markdown, '^_Trace:.*$', '', 'gn'),
                           '(no usable model output)\\s*\\(.*$', '\\1', 'gn') AS markdown
       FROM cve.digests WHERE run_id = $1 ORDER BY id DESC LIMIT 1`,
    [runId],
  );
  return rows[0]?.markdown ?? null;
}

export interface SentMessage {
  caption: string;
  sentAt: Date | null;
  /** The runs behind a daily message; empty for a weekly one. */
  runIds: number[];
}

/** The last CVE message. The weekly watch report goes through the same table and is not one. */
export async function lastMessage(db: Db): Promise<SentMessage | null> {
  const rows = await db.query<SentMessage>(
    `SELECT caption, sent_at AS "sentAt",
            CASE WHEN kind = 'daily' THEN to_jsonb(ref_ids) ELSE '[]' END AS "runIds"
       FROM cve.notifications WHERE status = 'sent' AND kind IN ('daily', 'weekly')
      ORDER BY sent_at DESC NULLS LAST, id DESC LIMIT 1`,
  );
  return rows[0] ?? null;
}
