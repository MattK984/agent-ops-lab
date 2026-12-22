import path from "node:path";
import type { Db } from "@/db/client";
import { openPostgres, writeAccess } from "@/db/postgres";
import { openSample } from "@/db/sample";
import { readConfig, repoRoot } from "@/lib/config";

/** One data source per process. It hangs on globalThis because Next bundles pages, the proxy and
 * the start hook apart from each other. */
interface Shared {
  db?: Promise<Db>;
  roleChecked?: boolean;
}
const key = Symbol.for("agent-ops-dashboard.db");
const shared = ((globalThis as Record<symbol, unknown>)[key] ??= {}) as Shared;

function open(): Promise<Db> {
  if (readConfig().source === "postgres") return Promise.resolve(openPostgres());
  // DASHBOARD_SEED: other seed files (comma list), used by the tests.
  const seeds = (process.env["DASHBOARD_SEED"] || "seed/plant.jsonl,seed/demo.jsonl").split(",");
  return openSample(
    repoRoot(),
    seeds.map((file) => path.resolve(/* turbopackIgnore: true */ process.cwd(), file)),
  );
}

/** The database, after the check that its role can only read. A role that can write ends the
 * process: no page is ever served through it. */
export async function getDb(): Promise<Db> {
  const db = await (shared.db ??= open());
  if (!shared.roleChecked) {
    if (readConfig().source === "postgres") {
      const problem = await writeAccess(db);
      if (problem) {
        console.error(`dashboard: refusing to start: the database role must be read-only, but ${problem}`);
        process.exit(1);
      }
    }
    shared.roleChecked = true;
  }
  return db;
}

/** Does the database answer? Details go to the log only. */
export async function databaseAnswers(): Promise<boolean> {
  try {
    await (await getDb()).query("SELECT 1");
    return true;
  } catch (error) {
    const code = error instanceof Error && "code" in error ? ` (${String(error.code)})` : "";
    console.error(`dashboard: the database does not answer: ${error instanceof Error ? error.message : "unknown"}${code}`);
    return false;
  }
}
