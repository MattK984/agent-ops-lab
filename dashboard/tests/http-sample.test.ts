import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { App } from "./server";

/** The numbers of the appendix in the spec, on the pages it names. */
let app: App;
beforeAll(async () => void (app = await App.sample()));
afterAll(() => app.stop());

describe("overview", () => {
  test("headline, sentence, priorities", async () => {
    const { status, text } = await app.get("/");
    expect(status).toBe(200);
    expect(text).toContain("65 findings to contain now");
    expect(text).toContain("1,247 open on 15 assets, 972 of them bundled on 2 assets, 275 left one by one.");
    expect(text).toContain("P1 65 contain now P2 104 next window P3 103 regular cycle P4 3 backlog");
    expect(text).toContain("One update, 972 flaws bkp-01: 486");
    expect(text).toContain("scada-01: 486");
    expect(text).toContain("Read-only, data of 22 Dec 2026, 17:27");
    expect(text).toContain("Sample data");
  });

  test("contain now: the first 6, in order", async () => {
    const { text, body } = await app.get("/");
    const rows = [...text.matchAll(/(CVE-\d+-\d+)Known exploited ([a-z0-9-]+-01)\D+?(\d\.\d) Agrees with rule/g)].map((m) => m.slice(1));
    expect(rows).toEqual([
      ["CVE-2024-40711", "bkp-01", "9.8"], ["CVE-2025-25249", "fw-ot-01", "9.8"], ["CVE-2025-59718", "fw-ot-01", "9.8"],
      ["CVE-2026-24858", "fw-ot-01", "9.8"], ["CVE-2026-111497", "scada-01", "9.8"], ["CVE-2025-22224", "srv-virt-01", "8.2"],
    ]);
    expect(text).toContain("6 of 65 shown.");
    expect(body).toContain('href="/findings/CVE-2024-40711?host=bkp-01"');
  });

  test("the newest 5 runs and the last message", async () => {
    const { text, body } = await app.get("/");
    const runs = [...body.matchAll(/href="\/runs\/(\d)">\d</g)].map((m) => m[1]);
    expect(runs).toEqual(["6", "5", "4", "3", "2"]);
    expect(text).toContain("2 ok 5 min 21 s $0.0994");
    expect(text).toContain("CVE triage · Musterwerk GmbH · 63 new P1 Made-up message for the demo");
    expect(text).toContain("Open the digest of run 2");
  });
});

describe("assets", () => {
  // one by one: P1, P2, P3, P4; bundled
  const table: [string, number, number, number, number, number][] = [
    ["bkp-01", 3, 19, 9, 0, 486], ["eng-ws-01", 0, 10, 5, 0, 0], ["fw-ot-01", 18, 11, 40, 2, 0], ["hist-01", 3, 14, 2, 0, 0],
    ["mes-01", 0, 0, 3, 0, 0], ["opc-gw-01", 2, 0, 4, 0, 0], ["plc-pack-01", 0, 4, 4, 0, 0], ["plc-press-01", 1, 1, 1, 0, 0],
    ["plc-util-01", 3, 8, 8, 0, 0], ["ra-gw-01", 10, 1, 6, 1, 0], ["scada-01", 10, 8, 5, 0, 486], ["srv-virt-01", 3, 1, 2, 0, 0],
    ["sw-cell-01", 1, 3, 3, 0, 0], ["sw-core-01", 11, 24, 9, 0, 0], ["tape-01", 0, 0, 2, 0, 0],
  ];
  test.each(table)("%s", async (host, p1, p2, p3, p4, bundled) => {
    const { text } = await app.get(`/assets?host=${host}`);
    const sum = p1 + p2 + p3 + p4;
    expect(text).toContain(`P1 ${p1} P2 ${p2} P3 ${p3} P4 ${p4}`);
    expect(text).toContain(`All ${sum} P1 ${p1} P2 ${p2} P3 ${p3} P4 ${p4}`);
    expect(text.includes(`Plus ${bundled} bundled flaws`)).toBe(bundled > 0);
  });

  test("fw-ot-01 is open by default, in 3 pages of 25, 25 and 21", async () => {
    const flaws = async (url: string) => [...(await app.get(url)).body.matchAll(/<td><a class="id" href="\/findings/g)].length;
    const { text, body } = await app.get("/assets");
    expect(body).toMatch(/id="asset-name">fw-ot-01</);
    expect(text).toContain("Page 1 of 3");
    expect(text).toContain("If it fails high, the main barrier in front of all control zones Way in the conduit between");
    expect(await Promise.all(["/assets", "/assets?page=2", "/assets?page=3"].map(flaws))).toEqual([25, 25, 21]);
    expect((await app.get("/assets?page=4")).status).toBe(404);
  });

  test("strips by level, from 4 to 1", async () => {
    const { body } = await app.get("/assets");
    expect([...body.matchAll(/<section class="strip"><h2>([\d.]+)/g)].map((m) => m[1])).toEqual(["4", "3.5", "3", "2", "1"]);
    expect([...body.matchAll(/class="tile( open)?"/g)]).toHaveLength(15);
  });

  test("filters: one priority, and the bundled findings on request", async () => {
    expect((await app.get("/assets?host=scada-01&priority=P2")).body.match(/class="chip p[134]">P\d<\/span><\/td>/)).toBeNull();
    const { text } = await app.get("/assets?host=scada-01&priority=bundle&page=20");
    expect(text).toContain("Bundled findings");
    expect(text).toContain("Page 20 of 20");
  });
});

describe("finding", () => {
  test("CVE-2025-22226 on srv-virt-01", async () => {
    const { text } = await app.get("/findings/CVE-2025-22226?host=srv-virt-01");
    for (const part of [
      "How it became P1", "Agrees with rule", "CVSS 6.0", "Known exploited Since 2025-03-04", "assess-ot-v2",
      "Unconfirmed, no person has approved it", "What the model wrote",
      "Assessed in run 5: P1. Agrees with rule 22 Dec 2026, 13:02 Assessed in run 2: P2. Model lowered from P1",
    ]) expect(text).toContain(part);
    expect(text.match(/From rules, no model/g)).toHaveLength(3);
  });

  test("CVE-2026-144371 on scada-01, with the made-up decision", async () => {
    const { text, body } = await app.get("/findings/CVE-2026-144371?host=scada-01");
    for (const part of [
      "Rule P1 CVSS 9.0 >= 9.0", "Model P2 Wanted to lower it from P1 to P2.",
      "Guard Corrected the answer. Lowered without citing a compensating control; reset to rule priority P1.",
      "Result P1 Guard reset to P1.", "Earlier cases the model was shown None.", "The same flaw is open on bkp-01 as P2",
      "Accepted until 16 Jan 2027 Made-up decision for the demo", "Check validity with python -m cve_triage.explain",
      "Risk accepted until 16 Jan 2027 by demo: plant manager",
    ]) expect(text).toContain(part);
    expect(body).toContain('href="/findings/CVE-2026-144371?host=bkp-01"');
  });

  test("CVE-2021-40360: the first assessment had no usable answer", async () => {
    const { text } = await app.get("/findings/CVE-2021-40360?host=scada-01");
    expect(text).toContain("Assessed in run 4: P2. Agrees with rule 22 Dec 2026, 13:02 Assessed in run 2: P2. No usable model answer, rule stands");
  });

  test("without an asset: a list of 2, or the only one", async () => {
    const { text } = await app.get("/findings/CVE-2026-144371");
    expect(text).toContain("This flaw was found on 2 assets.");
    expect((await app.get("/findings/CVE-2025-22226")).text).toContain("CVE-2025-22226 on srv-virt-01");
  });
});

describe("run", () => {
  test("run 2 shows the baseline digest, its links and no trace", async () => {
    const { text, body } = await app.get("/runs/2");
    expect(text).toContain("Baseline scan: all known CVEs of the inventory's products");
    expect(text).toContain("Cost $0.0994");
    expect(body).toContain('<a href="https://nvd.nist.gov/vuln/detail/CVE-2024-40711">');
    expect(body).not.toContain("_Trace:");
  });
  test("run 1 failed", async () => {
    const { text } = await app.get("/runs/1");
    expect(text).toContain("Status failed");
    expect(text).toContain("No digest stored");
    expect(text).not.toContain("run failed");
  });
});

describe("safety", () => {
  const PATHS = ["/", "/assets", "/findings/CVE-2026-144371?host=scada-01", "/runs/2", "/healthz", "/nope", "/_next/static/nope.js", "/_next/image"];

  test("only GET and HEAD are answered", async () => {
    for (const path of PATHS) {
      for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
        expect([method, path, (await app.get(path, { method })).status]).toEqual([method, path, 405]);
      }
    }
    expect((await app.get("/", { method: "HEAD" })).status).toBe(200);
  });

  test("bad and unknown values are 404", async () => {
    for (const path of [
      "/assets?host=x%27--", "/assets?host=unknown-01", "/assets?priority=P5", "/assets?page=0", "/assets?host=a&host=b",
      "/findings/CVE-1", "/findings/CVE-2099-99999", "/findings/CVE-2026-144371?host=tape-01", "/runs/x", "/runs/999", "/nope",
    ]) expect([path, (await app.get(path)).status]).toEqual([path, 404]);
  });

  test("headers, and nothing from another host", async () => {
    for (const path of PATHS) {
      const { headers, body } = await app.get(path);
      const csp = headers.get("content-security-policy") ?? "";
      for (const part of ["default-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"]) expect(csp).toContain(part);
      expect(csp).not.toMatch(/unsafe|https?:/);
      expect(headers.get("x-content-type-options")).toBe("nosniff");
      expect(headers.get("referrer-policy")).toBe("no-referrer");
      expect(headers.get("cache-control")).toContain("no-store");
      expect(headers.has("x-powered-by")).toBe(false);
      expect(body).not.toMatch(/\s(?:src|srcset|action|poster)="(?:https?:)?\/\//);
      expect(body).not.toMatch(/<link[^>]+href="(?:https?:)?\/\//);
      expect(body).not.toMatch(/\sstyle="/);
    }
    const nonces = await Promise.all([app.get("/"), app.get("/")]);
    expect(nonces[0]?.headers.get("content-security-policy")).not.toBe(nonces[1]?.headers.get("content-security-policy"));
  });

  test("health", async () => {
    const { status, body } = await app.get("/healthz");
    expect([status, body]).toEqual([200, "ok"]);
  });
});
