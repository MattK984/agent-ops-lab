import path from "node:path";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import type { Db } from "@/db/client";
import { openPostgres, writeAccess } from "@/db/postgres";
import * as q from "@/db/queries";
import { CASES } from "./cases";
import { TEST_URL, applyRoleFile, postgresWith, type Throwaway } from "./databases";
import { PLANT, REPO, freePort, run, until } from "./server";

const PASSWORD = "throwaway-test-only";

describe.skipIf(!TEST_URL)("the reader role on Postgres", () => {
  let owner: Throwaway;
  let user: string;
  let readerUrl: URL;
  let reader: Db;
  /** The same role with read-only mode switched off, as an attacker would. */
  let unlocked: Db;

  beforeAll(async () => {
    owner = await postgresWith(CASES);
    user = owner.url.pathname.slice(1).replace("test", "reader");
    applyRoleFile(owner.url, user, "first-password");
    applyRoleFile(owner.url, user, PASSWORD); // safe to run twice, and sets the new password
    readerUrl = new URL(owner.url);
    readerUrl.username = user;
    readerUrl.password = PASSWORD;
    reader = openPostgres({ connectionString: readerUrl.href });
    unlocked = openPostgres({ connectionString: readerUrl.href, options: "-c default_transaction_read_only=off" });
  });
  afterAll(async () => {
    await reader.close();
    await unlocked.close();
    await owner.db.exec(`DROP OWNED BY ${user}; DROP ROLE ${user}`);
    await owner.drop();
  });

  const app = (url: URL, port: number) =>
    run(process.execPath, ["node_modules/next/dist/bin/next", "start", "-p", String(port)], {
      DASHBOARD_DATA: "postgres", CVE_INVENTORY: PLANT, PGHOST: url.hostname, PGPORT: url.port || "5432",
      PGUSER: decodeURIComponent(url.username), PGPASSWORD: decodeURIComponent(url.password), PGDATABASE: url.pathname.slice(1),
    }, path.join(REPO, "dashboard"));

  test("its settings", async () => {
    expect(await owner.db.query(
      "SELECT rolsuper, rolcreatedb, rolcreaterole, rolinherit, rolconnlimit FROM pg_roles WHERE rolname = $1", [user],
    )).toEqual([{ rolsuper: false, rolcreatedb: false, rolcreaterole: false, rolinherit: false, rolconnlimit: 5 }]);
    expect(await reader.query("SHOW default_transaction_read_only")).toEqual([{ default_transaction_read_only: "on" }]);
    expect(await reader.query("SHOW statement_timeout")).toEqual([{ statement_timeout: "5s" }]);
  });

  test("every query of the pages works with it", async () => {
    expect((await q.openCounts(reader)).length).toBeGreaterThan(0);
    expect(await q.firstOpenP1(reader, 6)).toEqual(await q.firstOpenP1(owner.db, 6));
    expect(await q.openOnAsset(reader, "hist-01", "P2", 25, 0)).toHaveLength(1);
    expect(await q.placesOf(reader, "CVE-2026-2007")).toHaveLength(1);
    expect(await q.findingDetail(reader, "CVE-2026-2007", "hist-01")).not.toBeNull();
    expect(await q.assessments(reader, "CVE-2026-2007", "hist-01")).toHaveLength(1);
    expect(await q.events(reader, "CVE-2026-2007", "hist-01")).toHaveLength(4);
    expect((await q.riskDecision(reader, "CVE-2026-2007", "hist-01"))?.accepted).toBe(false);
    expect(await q.newestRuns(reader, 5)).toHaveLength(3);
    expect((await q.runById(reader, 1))?.status).toBe("ok");
    expect(await q.dataTime(reader)).toEqual(new Date("2026-12-20T11:30:00Z"));
    expect(await q.digestOf(reader, 1)).toContain("CVE triage digest");
    expect((await q.lastMessage(reader))?.runIds).toEqual([1]);
  });

  // So the grants must hold on their own.
  test("read-only mode can be switched off", async () => {
    expect(await unlocked.query("SHOW transaction_read_only")).toEqual([{ transaction_read_only: "off" }]);
  });

  test.each([
    ["INSERT", "INSERT INTO cve.runs (window_start, window_end) VALUES (now(), now())"],
    ["INSERT a decision", "INSERT INTO cve.finding_events (cve_id, host_id, event, reason) VALUES ('x', 'y', 'decision', 'risk_accepted')"],
    ["UPDATE", "UPDATE cve.runs SET status = 'ok'"],
    ["DELETE", "DELETE FROM cve.digests"],
    ["TRUNCATE", "TRUNCATE cve.notifications"],
    ["CREATE TABLE", "CREATE TABLE cve.x (id int)"],
    ["CREATE SCHEMA", "CREATE SCHEMA x"],
  ])("%s fails", async (_name, sql) => {
    await expect(reader.exec(sql)).rejects.toThrow(/read-only transaction|permission denied/);
    await expect(unlocked.exec(sql)).rejects.toThrow("permission denied");
  });

  test.each([
    "analyses.langsmith_run_id", "analyses.embedding", "runs.langsmith_trace", "runs.error", "cves.raw",
    "notifications.document", "notifications.message_id", "notifications.last_error",
  ])("%s cannot be selected", async (column) => {
    const [table, name] = column.split(".");
    await expect(reader.query(`SELECT ${name} FROM cve.${table}`)).rejects.toThrow("permission denied");
  });

  test("the check knows who can write", async () => {
    expect(await writeAccess(reader)).toBeNull();
    expect(await writeAccess(owner.db)).toBe("it is a superuser");
    await owner.db.exec(`GRANT UPDATE (status) ON cve.runs TO ${user}`);
    expect(await writeAccess(reader)).toBe("it can write to a table in schema cve");
    await owner.db.exec(`REVOKE UPDATE (status) ON cve.runs FROM ${user}; GRANT CREATE ON SCHEMA cve TO ${user}`);
    expect(await writeAccess(reader)).toBe("it can create objects in schema cve");
    applyRoleFile(owner.url, user, PASSWORD); // brings the grants back to the list
    expect(await writeAccess(reader)).toBeNull();
  });

  test("the app refuses to start as the owner", async () => {
    const p = app(owner.url, await freePort());
    expect(await p.ended).toBe(1);
    expect(p.output()).toContain("refusing to start: the database role must be read-only, but it is a superuser");
    expect(p.output()).not.toContain("dashboard: ready");
  });

  test("the app starts as the reader and shows live data, not labelled as sample", async () => {
    const port = await freePort();
    const p = app(readerUrl, port);
    await until("the live server", () => p.output().includes("dashboard: ready, data=postgres"), p);
    const page = await (await fetch(`http://127.0.0.1:${port}/`)).text();
    p.child.kill("SIGTERM");
    await p.ended;
    expect(page).toContain("findings to contain now");
    expect(page).not.toContain("Sample data");
  });
});
