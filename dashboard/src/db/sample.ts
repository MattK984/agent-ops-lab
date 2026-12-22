import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import type { Db } from "@/db/client";

export interface SeedRow {
  t: string;
  r: Record<string, unknown>;
}

const TABLES = ["runs", "cves", "analyses", "finding_events", "digests", "notifications"];
const COLUMN = /^[a-z_]+$/;

/** db/init and every migration, in order, without the psql-only statements. Those
 * (`SELECT format(…) \gexec`) only create the agent role and its grants. */
export function schemaFiles(repo: string): string[] {
  const dirs = ["db/init", "db/migrations"].map((d) => path.join(/* turbopackIgnore: true */ repo, d));
  return dirs
    .flatMap((dir) => readdirSync(dir).filter((f) => f.endsWith(".sql")).sort().map((f) => path.join(dir, f)))
    .map((file) => readFileSync(file, "utf8").replace(/^SELECT format\([\s\S]*?\\gexec/gm, ""));
}

export function readSeed(file: string): SeedRow[] {
  return readFileSync(/* turbopackIgnore: true */ file, "utf8")
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line) => JSON.parse(line) as SeedRow);
}

/** Insert seed rows, parents first as in the file. Rows with the same table and columns go in together. */
export async function insertRows(db: Db, rows: SeedRow[]): Promise<void> {
  const batches = new Map<string, { table: string; columns: string[]; rows: Record<string, unknown>[] }>();
  for (const { t: table, r } of rows) {
    if (!TABLES.includes(table)) throw new Error(`seed: unknown table ${table}`);
    const row = table === "cves" ? { raw: {}, ...r } : r;
    const columns = Object.keys(row).sort();
    const key = `${table}:${columns.join()}`;
    const batch = batches.get(key) ?? { table, columns, rows: [] };
    batch.rows.push(row);
    batches.set(key, batch);
  }
  for (const table of TABLES) {
    for (const batch of [...batches.values()].filter((b) => b.table === table)) {
      if (!batch.columns.every((c) => COLUMN.test(c))) throw new Error(`seed: bad column name in ${table}`);
      const columns = batch.columns.join(", ");
      await db.query(
        `INSERT INTO cve.${table} (${columns})
         SELECT ${columns} FROM jsonb_populate_recordset(NULL::cve.${table}, $1::jsonb)`,
        [JSON.stringify(batch.rows)],
      );
    }
  }
}

/** The sample database: PGlite in memory with the real schema and the seed files. */
export async function openSample(repo: string, seeds: string[]): Promise<Db> {
  const [{ PGlite }, { vector }] = await Promise.all([
    import("@electric-sql/pglite"),
    import("@electric-sql/pglite-pgvector"),
  ]);
  const lite = await PGlite.create({ extensions: { vector } });
  const db: Db = {
    query: async <Row>(sql: string, params: unknown[] = []) => (await lite.query<Row>(sql, params)).rows,
    exec: async (sql) => {
      await lite.exec(sql);
    },
    close: () => lite.close(),
  };
  for (const sql of schemaFiles(repo)) await db.exec(sql);
  for (const file of seeds) await insertRows(db, readSeed(file));
  return db;
}
