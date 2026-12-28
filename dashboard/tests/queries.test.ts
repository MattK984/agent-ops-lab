import path from "node:path";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import type { Db } from "@/db/client";
import * as q from "@/db/queries";
import { readSeed } from "@/db/sample";
import { decidedBy } from "@/lib/findings";
import { CASES, DECIDED, LEAKS } from "./cases";
import { TEST_URL, liteWith, postgresWith } from "./databases";
import { REPO } from "./server";

const sample = ["plant", "demo"].flatMap((f) => readSeed(path.join(REPO, `dashboard/seed/${f}.jsonl`)));

/** Everything the pages read, for the pairs that matter. */
async function everything(db: Db, pairs: [string, string][], runs: number[]) {
  const counts = await q.openCounts(db);
  return {
    counts,
    first: await q.firstOpenP1(db, 100),
    lists: await Promise.all(
      [...new Set(counts.map((c) => c.hostId))].flatMap((host) =>
        ([undefined, "P1", "P3", "bundle"] as const).map((filter) => q.openOnAsset(db, host, filter, 25, 0)),
      ),
    ),
    pairs: await Promise.all(
      pairs.map(async ([cve, host]) => ({
        places: await q.placesOf(db, cve),
        detail: await q.findingDetail(db, cve, host),
        assessments: await q.assessments(db, cve, host),
        events: await q.events(db, cve, host),
        decision: await q.riskDecision(db, cve, host),
      })),
    ),
    runs: await q.newestRuns(db, 5),
    digests: await Promise.all(runs.map(async (id) => [await q.runById(db, id), await q.digestOf(db, id)])),
    dataTime: await q.dataTime(db),
    message: await q.lastMessage(db),
  };
}

const SAMPLE_PAIRS: [string, string][] = [
  ["CVE-2025-22226", "srv-virt-01"], ["CVE-2026-144371", "scada-01"], ["CVE-2021-40360", "scada-01"], ["CVE-2024-40711", "bkp-01"],
];
const CASE_PAIRS: [string, string][] = [
  ...DECIDED.map(([cve]): [string, string] => [cve, "opc-gw-01"]),
  ["CVE-2026-2001", "hist-01"], ["CVE-2026-2002", "ghost-01"], ["CVE-2026-2004", "tape-01"], ["CVE-2026-2005", "tape-01"],
  ["CVE-2026-2006", "tape-01"], ["CVE-2026-2007", "hist-01"],
];

describe("sample data", () => {
  let db: Db;
  beforeAll(async () => void (db = await liteWith(sample)));
  afterAll(() => db.close());

  test("decided by, over all open findings, as in the appendix of the spec", async () => {
    const hosts = [...new Set((await q.openCounts(db)).map((c) => c.hostId))];
    const lists = await Promise.all(
      hosts.flatMap((h) => [q.openOnAsset(db, h, undefined, 10_000, 0), q.openOnAsset(db, h, "bundle", 10_000, 0)]),
    );
    const all = lists.flat();
    const tally: Record<string, number> = {};
    for (const f of all) tally[decidedBy(f)] = (tally[decidedBy(f)] ?? 0) + 1;
    expect(tally).toEqual({
      "Monthly update, by rule": 972, "Agrees with rule": 121, "Rule only": 97,
      "Model raised from P2": 26, "Model raised from P3": 27, "Guard reset to P1": 4,
    });
    expect(all).toHaveLength(1247);
    expect(all.filter((f) => f.needsReview)).toHaveLength(7);
    expect(all.filter((f) => f.cvss === null)).toHaveLength(0);
  });

  test("the demo rows: one acceptance, one approval, one message", async () => {
    expect(await q.riskDecision(db, "CVE-2026-144371", "scada-01")).toMatchObject({
      accepted: true, actor: "demo: plant manager", validUntil: "2027-01-16", synthetic: true,
    });
    expect((await q.findingDetail(db, "CVE-2024-40711", "bkp-01"))?.tier).toBe("approved");
    expect((await q.findingDetail(db, "CVE-2025-22226", "srv-virt-01"))?.tier).toBe("unconfirmed");
    const message = await q.lastMessage(db);
    expect(message?.runIds).toEqual([2]);
    const named = [...(message?.caption ?? "").matchAll(/<b>([a-z0-9-]+)<\/b> <a [^>]*>(CVE-[\d-]+)/g)];
    const p1 = (await q.firstOpenP1(db, 100)).map((f) => `${f.hostId} ${f.cveId}`);
    expect(named.map((m) => p1.includes(`${m[1]} ${m[2]}`))).toEqual([true, true, true]);
  });
});

describe("special cases", () => {
  let db: Db;
  beforeAll(async () => void (db = await liteWith(CASES)));
  afterAll(() => db.close());

  test("order: priority, known exploited, score with no score last, asset, CVE id", async () => {
    expect((await q.firstOpenP1(db, 10)).map((f) => f.cveId)).toEqual([
      "CVE-2026-2003", "CVE-2026-1006", "CVE-2026-1007", "CVE-2026-2002",
    ]);
  });

  test("a retired pair is not open, a reopened one is", async () => {
    expect(await q.openOnAsset(db, "hist-01", undefined, 10, 0)).toMatchObject([{ cveId: "CVE-2026-2007" }]);
    expect(await q.findingDetail(db, "CVE-2026-2001", "hist-01")).toMatchObject({ open: false, retireReason: "host_removed" });
  });

  test("no query returns rejected text, error text, trace ids or a URL in an action", async () => {
    const all = JSON.stringify(await everything(db, CASE_PAIRS, [1, 2, 3]));
    for (const leak of Object.values(LEAKS)) expect(all).not.toContain(leak);
  });

  test("the last message is the last CVE message, not a newer watch report", async () => {
    const newest = await db.query<{ kind: string }>(
      "SELECT kind FROM cve.notifications WHERE status = 'sent' ORDER BY sent_at DESC LIMIT 1",
    );
    expect(newest).toEqual([{ kind: "watch" }]);
    const message = await q.lastMessage(db);
    expect(message?.runIds).toEqual([1]);
    expect(message?.caption).toContain("Old &amp; sent");
  });

  test("a rejected answer leaves neither priority nor text", async () => {
    expect(await q.findingDetail(db, "CVE-2026-1005", "opc-gw-01")).toMatchObject({
      modelPriority: null, rationale: null, action: null, guardReasons: ["invalid priority", "rule priority P2 stands"],
    });
    expect((await q.findingDetail(db, "CVE-2026-1004", "opc-gw-01"))?.guardReasons).toEqual([
      "No usable model answer", "rule priority P2 stands",
    ]);
  });
});

describe.skipIf(!TEST_URL)("Postgres gives the same results as PGlite", () => {
  test.each([
    ["sample data", sample, SAMPLE_PAIRS, [1, 2, 5]],
    ["special cases", CASES, CASE_PAIRS, [1, 2, 3]],
  ])("%s", async (_name, rows, pairs, runs) => {
    const lite = await liteWith(rows);
    const postgres = await postgresWith(rows);
    try {
      expect(await everything(postgres.db, pairs, runs)).toEqual(await everything(lite, pairs, runs));
    } finally {
      await postgres.drop();
      await lite.close();
    }
  }, 60_000);
});
