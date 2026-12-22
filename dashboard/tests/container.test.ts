import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, expect, test } from "vitest";
import { PLANT, REPO, freePort, run, until, visibleText } from "./server";

/** What the image runs, started the way the container starts it. */
let image: string;
let peakFile: string;
beforeAll(() => {
  image = mkdtempSync(path.join(tmpdir(), "dashboard-image-"));
  execFileSync(process.execPath, ["container/assemble.mjs", image], { cwd: path.join(REPO, "dashboard") });
  peakFile = path.join(image, "memory.peak");
  writeFileSync(peakFile, `${141 * 1024 * 1024}\n`);
});
afterAll(() => rmSync(image, { recursive: true }));

const start = (env: Record<string, string>) =>
  run(process.execPath, ["start.mjs"], {
    MEMORY_PEAK_FILE: peakFile, CVE_INVENTORY: PLANT, HOSTNAME: "127.0.0.1",
    PGHOST: "127.0.0.1", PGPORT: "1", PGUSER: "secret-user", PGPASSWORD: "secret-password", PGDATABASE: "secret-db", ...env,
  }, image);

test("PGlite is not in the image", () => {
  const files = readdirSync(image, { recursive: true }).map(String);
  expect(files.filter((f) => /@electric-sql\/|pglite\.(wasm|data)/.test(f))).toEqual([]);
  expect(files).toContain("server.js");
});

test("the database is down: 503 without details, then the time limit stops the server", async () => {
  const port = await freePort();
  const p = start({ PORT: String(port), DASHBOARD_MAX_SECONDS: "6" });
  await until("the server", () => p.output().includes("started without a database"), p);
  for (const url of ["/", "/assets", "/runs/1", "/healthz"]) {
    const response = await fetch(`http://127.0.0.1:${port}${url}`);
    const body = await response.text();
    expect([url, response.status]).toEqual([url, 503]);
    expect(visibleText(body).trim()).toBe(url === "/healthz" ? "unavailable" : "CVE triage The database does not answer.");
    expect(body).not.toMatch(/secret|ECONNREFUSED|127\.0\.0\.1/);
  }
  expect((await fetch(`http://127.0.0.1:${port}/`, { method: "POST" })).status).toBe(405);
  expect(await p.ended).toBe(0);
  expect(p.output().match(/^dashboard: stopped .*$/gm)).toEqual(["dashboard: stopped reason=time-limit exit=0 peak_mib=141"]);
  expect(p.output()).not.toContain("secret-password");
  await expect(fetch(`http://127.0.0.1:${port}/healthz`)).rejects.toThrow();
});

test("docker stop logs the peak once, too", async () => {
  const p = start({ PORT: String(await freePort()), MEMORY_PEAK_FILE: "/nonexistent" });
  await until("the server", () => p.output().includes("started without a database"), p);
  p.child.kill("SIGTERM");
  expect(await p.ended).toBe(0);
  expect(p.output().match(/^dashboard: stopped .*$/gm)).toEqual(["dashboard: stopped reason=stopped exit=0 peak_mib=unknown"]);
});

test.each([
  ["sample data", { DASHBOARD_DATA: "sample" }, "this image serves live data only"],
  ["a wrong limit", { DASHBOARD_MAX_SECONDS: "0" }, "DASHBOARD_MAX_SECONDS must be"],
  ["a missing inventory", { CVE_INVENTORY: "/nonexistent.yaml" }, "refusing to start: ENOENT"],
])("refuses %s", async (_name, env, text) => {
  const p = start({ PORT: String(await freePort()), ...env });
  expect(await p.ended).toBe(1);
  expect(p.output()).toContain(text);
});
