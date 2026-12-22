import { Pool, type PoolConfig } from "pg";
import type { Db } from "@/db/client";

/** Postgres from the standard PG* variables (or `config`, used by the tests). */
export function openPostgres(config: PoolConfig = {}): Db {
  const pool = new Pool({
    max: 3,
    connectionTimeoutMillis: 3000,
    query_timeout: 6000,
    idleTimeoutMillis: 30_000,
    application_name: "agent-ops-dashboard",
    ...config,
  });
  // An idle connection that breaks must not end the process; the next query reports it.
  pool.on("error", (error) => {
    console.error(`dashboard: idle database connection lost: ${error.message}`);
  });
  return {
    query: async <Row>(sql: string, params: unknown[] = []) => (await pool.query(sql, params)).rows as Row[],
    exec: async (sql) => {
      await pool.query(sql);
    },
    close: () => pool.end(),
  };
}

/** Why the current role is too powerful for a read-only page, or null if it can only read. */
export async function writeAccess(db: Db): Promise<string | null> {
  const [role] = await db.query<{ superuser: boolean; creates: boolean; writes: boolean }>(`
    SELECT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) AS superuser,
           coalesce((SELECT has_schema_privilege(n.oid, 'CREATE') FROM pg_namespace n WHERE n.nspname = 'cve'), false)
             AS creates,
           EXISTS (
             SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'cve' AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
                AND (has_table_privilege(c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE')
                     OR has_any_column_privilege(c.oid, 'INSERT, UPDATE')
                     OR pg_has_role(c.relowner, 'MEMBER'))
           ) AS writes`);
  if (!role || role.superuser) return "it is a superuser";
  if (role.creates) return "it can create objects in schema cve";
  if (role.writes) return "it can write to a table in schema cve";
  return null;
}
