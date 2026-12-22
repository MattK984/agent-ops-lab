import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import type { SeedRow } from "@/db/sample";

export const REPO = path.resolve(import.meta.dirname, "../..");
export const BANK = path.join(REPO, "agents/cve_triage/inventory/bank-estate.yaml");
export const PLANT = path.join(REPO, "agents/cve_triage/inventory/plant-estate.yaml");

export function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const address = probe.address();
      probe.close(() => {
        if (address && typeof address === "object") resolve(address.port);
        else reject(new Error("no free port"));
      });
    });
  });
}

export interface Process {
  child: ChildProcess;
  output: () => string;
  /** Exit code once it has ended. */
  ended: Promise<number | null>;
}

export function run(command: string, args: string[], env: Record<string, string>, cwd: string): Process {
  const inherited = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !/^(PG|DASHBOARD_|CVE_|NODE_ENV|NEXT_|VITEST)/.test(k)),
  );
  const child = spawn(command, args, { cwd, env: { ...inherited, NODE_ENV: "production", ...env } });
  let output = "";
  child.stdout.on("data", (d: Buffer) => (output += d.toString()));
  child.stderr.on("data", (d: Buffer) => (output += d.toString()));
  return { child, output: () => output, ended: new Promise((resolve) => child.once("close", resolve)) };
}

export async function until(what: string, condition: () => boolean, process_: Process): Promise<void> {
  for (let i = 0; i < 400; i++) {
    if (condition()) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  process_.child.kill("SIGKILL");
  throw new Error(`timeout waiting for ${what}:\n${process_.output()}`);
}

export interface Page {
  status: number;
  headers: Headers;
  body: string;
  /** What a reader sees: no scripts, no tags, entities decoded, one space between words. */
  text: string;
}

export function visibleText(html: string): string {
  return html
    .replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>|<!--[\s\S]*?-->/g, "")
    .replace(/<\/?(?:strong|span|a|code)\b[^>]*>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");
}

export class App {
  private constructor(readonly process: Process, readonly base: string) {}

  /** `next start` in sample mode. `rows`: only these instead of the committed sample data. */
  static async sample(rows?: SeedRow[], inventory = PLANT): Promise<App> {
    const port = await freePort();
    const env: Record<string, string> = { DASHBOARD_DATA: "sample", CVE_INVENTORY: inventory };
    if (rows) {
      const file = path.join(mkdtempSync(path.join(tmpdir(), "dashboard-seed-")), "rows.jsonl");
      writeFileSync(file, rows.map((r) => JSON.stringify(r)).join("\n"));
      env["DASHBOARD_SEED"] = file;
    }
    const dir = path.join(REPO, "dashboard");
    const p = run(process.execPath, ["node_modules/next/dist/bin/next", "start", "-p", String(port)], env, dir);
    await until("the sample server", () => p.output().includes("dashboard: ready"), p);
    return new App(p, `http://127.0.0.1:${port}`);
  }

  async get(url: string, init: RequestInit = {}): Promise<Page> {
    const response = await fetch(this.base + url, { redirect: "manual", ...init });
    const body = await response.text();
    return { status: response.status, headers: response.headers, body, text: visibleText(body) };
  }

  async stop(): Promise<void> {
    this.process.child.kill("SIGTERM");
    await this.process.ended;
  }
}
