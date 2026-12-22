import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import type { Db } from "@/db/client";
import { openPostgres } from "@/db/postgres";
import { insertRows, openSample, schemaFiles, type SeedRow } from "@/db/sample";
import { REPO } from "./server";

/** An owner connection to a throwaway Postgres. Each test file creates its own database in it. */
export const TEST_URL = process.env["TEST_DATABASE_URL"];

export async function liteWith(rows: SeedRow[]): Promise<Db> {
  const db = await openSample(REPO, []);
  await insertRows(db, rows);
  return db;
}

export interface Throwaway {
  db: Db;
  url: URL;
  drop: () => Promise<void>;
}

export async function postgresWith(rows: SeedRow[]): Promise<Throwaway> {
  if (!TEST_URL) throw new Error("TEST_DATABASE_URL is not set");
  const name = `dashboard_test_${randomBytes(6).toString("hex")}`;
  const admin = openPostgres({ connectionString: TEST_URL });
  await admin.exec(`CREATE DATABASE ${name}`);
  const url = new URL(TEST_URL);
  url.pathname = `/${name}`;
  const db = openPostgres({ connectionString: url.href });
  for (const sql of schemaFiles(REPO)) await db.exec(sql);
  await insertRows(db, rows);
  return {
    db,
    url,
    drop: async () => {
      await db.close();
      await admin.exec(`DROP DATABASE ${name} WITH (FORCE)`);
      await admin.close();
    },
  };
}

/** Apply db/roles/dashboard_reader.sql the way ops/dashboard.sh does: psql, variables on stdin. */
export function applyRoleFile(url: URL, user: string, password: string): void {
  const file = readFileSync(path.join(REPO, "db/roles/dashboard_reader.sql"), "utf8");
  const result = spawnSync(process.env["PSQL"] || "psql", ["-X", "-q", "-v", "ON_ERROR_STOP=1", "--single-transaction", "-d", url.href, "-f", "-"], {
    input: `\\set reader_user '${user}'\n\\set reader_pw '${password}'\n${file}`,
    encoding: "utf8",
  });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`psql: ${result.stderr}`);
}
