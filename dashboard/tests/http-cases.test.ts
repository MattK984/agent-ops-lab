import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { CASES, DECIDED, LEAKS, LINK, QUIET, SCRIPT } from "./cases";
import { App, BANK, visibleText } from "./server";

describe("special cases on a plant", () => {
  let app: App;
  beforeAll(async () => void (app = await App.sample(CASES)));
  afterAll(() => app.stop());

  test.each(DECIDED.map(([cve, text]) => [text, cve]))("decided by: %s", async (text, cve) => {
    const page = await app.get(`/findings/${cve}?host=opc-gw-01`);
    expect(page.text).toMatch(new RegExp(`Result P\\d ${text}\\.`));
    expect(page.text).toContain(`${text} `);
  });

  test("steps that did not happen say so, and only a usable answer is quoted", async () => {
    const pages = await Promise.all([1, 2, 3, 4, 5, 9].map((n) => app.get(`/findings/CVE-2026-100${n}`)));
    expect(pages.map((p) => p.text.includes("No model was asked"))).toEqual([true, true, true, false, false, false]);
    expect(pages.map((p) => p.text.includes("What the model wrote"))).toEqual([false, false, false, false, false, true]);
    expect(pages[3]?.text).toContain("Guard Refused the answer. No usable model answer; rule priority P2 stands.");
    expect(pages[4]?.text).toContain("Next step Model output rejected, rule floor P2");
    expect(pages[1]?.text).toContain("Needs review");
  });

  test("a retired pair", async () => {
    const { status, text } = await app.get("/findings/CVE-2026-2001?host=hist-01");
    expect(status).toBe(200);
    expect(text).toContain("No longer open since 20 Dec 2026: the asset was removed from the inventory.");
    expect((await app.get("/assets?host=hist-01")).text).not.toContain("CVE-2026-2001");
  });

  test("history: newest first, with events and decisions", async () => {
    const { text } = await app.get("/findings/CVE-2026-2007?host=hist-01");
    const order = [
      "Risk acceptance revoked by A. Person", "Risk accepted until 1 Feb 2027 by A. Person", "Reopened in run 2: the asset is affected again",
      "No longer open since run 2: the installed software is no longer affected", "Assessed in run 1: P2",
    ].map((part) => text.indexOf(part));
    expect(order).not.toContain(-1);
    expect(order).toEqual([...order].sort((a, b) => a - b));
    expect(text).toContain("Acceptance revoked");
    expect(text).not.toContain("Made-up");
  });

  test("an asset that is not in the inventory, and no score", async () => {
    const { text } = await app.get("/assets?host=ghost-01");
    expect(text).toContain("Not in the inventory");
    expect(text).toContain("ghost-01 not in the inventory P1 2");
    expect(text).toMatch(/CVE-2026-2003Known exploited 5\.0 P1 CVE-2026-2002 no score/);
    expect((await app.get("/")).text).toContain("ghost-01not in the inventory");
    expect((await app.get("/findings/CVE-2026-2002")).text).toContain("ghost-01 is not in the inventory.");
  });

  test("an asset without findings shows a 0", async () => {
    expect((await app.get("/assets")).text).toContain("mes-01Manufacturing execution system0");
    expect((await app.get("/assets?host=mes-01")).text).toContain("No open findings.");
  });

  test("a stored action with a URL is withheld", async () => {
    for (const cve of ["CVE-2026-2005", "CVE-2026-2006"]) {
      expect((await app.get(`/findings/${cve}`)).text).toContain("Action withheld: contains a URL (needs review)");
    }
  });

  test("scripts and foreign links are text", async () => {
    const finding = await app.get("/findings/CVE-2026-2004");
    expect(finding.text.split(`${SCRIPT} ${LINK}`)).toHaveLength(3); // rationale and description
    expect(finding.text).toContain(`Isolate it ${SCRIPT}`);
    const run = await app.get("/runs/1");
    expect(run.text).toContain(SCRIPT);
    expect(run.text).toContain("click here pixel CVE-2026-2004 fake user js");
    const overview = await app.get("/");
    expect(overview.text).toContain(`Old & sent <script>alert(1)</script> ${SCRIPT} here ${LINK}`);
    expect(overview.text).not.toContain("Not sent yet");
    for (const page of [finding, run, overview]) {
      const html = page.body.replace(/<script\b[^>]*nonce="[^"]+"[^>]*>[\s\S]*?<\/script>/g, "");
      expect(html).not.toContain("<script");
      const links = [...html.matchAll(/(?:href|src)="([^"]*)"/g)].map((m) => m[1] ?? "");
      expect(links.filter((l) => !l.startsWith("/") && !l.startsWith("https://nvd.nist.gov/"))).toEqual([]);
    }
  });

  test("a parser error in a digest is cut at the bracket", async () => {
    expect((await app.get("/runs/1")).text).toMatch(/P2: no usable model output (?!\()/);
  });

  test("what must never appear is in no response body", async () => {
    const urls = [
      "/", "/assets", "/runs/1", "/runs/2", "/runs/3", "/healthz", "/nope",
      ...["opc-gw-01", "ghost-01", "hist-01", "tape-01"].flatMap((h) => [`/assets?host=${h}`, `/assets?host=${h}&priority=P2`]),
      "/assets?host=opc-gw-01&priority=bundle",
      ...CASES.filter((r) => r.t === "cves").map((r) => `/findings/${String(r.r["cve_id"])}`),
    ];
    for (const url of urls) {
      const { body, status } = await app.get(url);
      expect([url, status]).toEqual([url, url === "/nope" ? 404 : 200]);
      for (const leak of Object.values(LEAKS)) expect([url, body.includes(leak)]).toEqual([url, false]);
    }
  });

  test("a failed run says failed and nothing more", async () => {
    expect((await app.get("/")).text).toMatch(/3 failed 2 ok/);
  });
});

test("a quiet bank: nothing to act on, nothing bundled, strips by zone", async () => {
  const app = await App.sample(QUIET, BANK);
  try {
    const { text } = await app.get("/");
    expect(text).toContain("Nothing to act on now");
    expect(text).toContain("1 open on 1 asset, 1 to handle one by one.");
    expect(text).toContain("P1 0 act now");
    expect(text).toContain("Act now No open P1.");
    expect(text).not.toMatch(/One update|Last message sent|bundled/);
    const { body } = await app.get("/assets");
    expect([...body.matchAll(/<section class="strip"><h2>([a-z]+)/g)].map((m) => m[1])).toEqual(["internet", "dmz", "internal", "restricted"]);
    expect(visibleText(body)).not.toContain("Way in");
  } finally {
    await app.stop();
  }
});

test("an empty plant: nothing to contain, no run", async () => {
  const app = await App.sample([]);
  try {
    const { text } = await app.get("/");
    expect(text).toContain("Nothing to contain now No open findings.");
    expect(text).toContain("no successful run yet");
    expect((await app.get("/assets")).status).toBe(200);
  } finally {
    await app.stop();
  }
});
