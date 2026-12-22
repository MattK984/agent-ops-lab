import { describe, expect, test } from "vitest";
import { readConfig } from "@/lib/config";
import { decidedBy, meaning, type Judgement } from "@/lib/findings";
import { captionText, cost, cutAtWord, dateTime, day, duration, plural, score, software } from "@/lib/format";
import { parseInventory, strips } from "@/lib/inventory";
import { parseCve, parseFilter, parseHost, parsePage, parseRunId } from "@/lib/params";

const judged = (over: Partial<Judgement>): Judgement => ({
  route: "llm", rulePriority: "P2", modelPriority: "P2", finalPriority: "P2", guardResult: "passed", hasModelError: false, ...over,
});

describe("decided by: the first match wins", () => {
  test.each<[string, Partial<Judgement>]>([
    ["Monthly update, by rule", { route: "bundle", guardResult: "corrected", hasModelError: true }],
    ["Rule only, waiting for the model", { route: "cap", hasModelError: true }],
    ["Rule only", { route: "rule-only", guardResult: "rejected" }],
    ["No usable model answer, rule stands", { hasModelError: true, guardResult: "rejected" }],
    ["Model answer rejected, rule stands", { guardResult: "rejected", modelPriority: "P1" }],
    ["Guard reset to P1", { guardResult: "corrected", rulePriority: "P1", finalPriority: "P1", modelPriority: "P2" }],
    ["Guard reset to P2", { guardResult: "corrected", rulePriority: "P1", finalPriority: "P2", modelPriority: "P4" }],
    ["Model raised from P3", { rulePriority: "P3", modelPriority: "P1", finalPriority: "P1" }],
    ["Model lowered from P1", { rulePriority: "P1", modelPriority: "P2" }],
    ["Agrees with rule", {}],
  ])("%s", (text, over) => {
    expect(decidedBy(judged(over))).toBe(text);
  });
});

test("the meaning of P1 depends on the sector", () => {
  expect([meaning("P1", true), meaning("P1", false), meaning("P4", true)]).toEqual(["contain now", "act now", "backlog"]);
});

test("texts are cut at a word, at most 160 characters with the ellipsis", () => {
  expect(cutAtWord("short  text")).toBe("short text");
  expect(cutAtWord("a".repeat(160))).toBe("a".repeat(160));
  const cut = cutAtWord("word ".repeat(40));
  expect(cut).toBe(`${"word ".repeat(31)}word…`);
  expect(cut.length).toBeLessThanOrEqual(160);
  expect(cutAtWord("b".repeat(200))).toHaveLength(160);
  // a word that ends exactly at the limit leaves no room for the ellipsis
  expect(cutAtWord(`${"c".repeat(9)} ${"d".repeat(150)} more`).length).toBeLessThanOrEqual(160);
});

test("times are Europe/Berlin, in winter and in summer", () => {
  expect(dateTime(new Date("2026-12-22T16:27:17Z"))).toBe("22 Dec 2026, 17:27");
  expect(dateTime(new Date("2026-06-30T22:05:00Z"))).toBe("1 Jul 2026, 00:05");
  expect(day("2027-01-16")).toBe("16 Jan 2027");
});

test("numbers", () => {
  expect([score(null), score(8), cost(0.0994), cost(null)]).toEqual(["no score", "8.0", "$0.0994", "not recorded"]);
  expect([plural(1, "finding"), plural(1247, "finding")]).toEqual(["1 finding", "1,247 findings"]);
  const start = new Date(0);
  expect([4e3, 321e3, 3700e3].map((ms) => duration(start, new Date(ms)))).toEqual(["4 s", "5 min 21 s", "1 h 1 min"]);
});

test("a caption loses its formatting and keeps everything else as text", () => {
  expect(captionText('<b>a</b> &amp; <a href="https://x.example">b</a>')).toBe("a & b");
  expect(captionText("&lt;script&gt; <script>x</script> 1 < 2 &#65;&#x42; &unknown;")).toBe(
    "<script> <script>x</script> 1 < 2 AB &unknown;",
  );
  expect(captionText("&amp;lt;b&amp;gt;")).toBe("&lt;b&gt;"); // decoded once, not twice
});

test("software names from CPE strings", () => {
  expect(software("cpe:2.3:a:siemens:simatic_wincc:7.5:sp2:*:*:*:*:*:*")).toBe("siemens simatic wincc 7.5 sp2");
  expect(software("cpe:2.3:a:veeam:veeam_backup_\\&_replication:12.1:*:*:*:*:*:*:*")).toBe("veeam veeam backup & replication 12.1");
});

test("parameters: anything but the pattern is refused", () => {
  expect(parseCve("CVE-2026-144371")).toBe("CVE-2026-144371");
  for (const bad of ["cve-2026-1", "CVE-2026-123", "CVE-2026-1234'", "CVE-2026-1234\n", ""]) expect(parseCve(bad)).toBeNull();
  expect([parseRunId("2"), parseRunId("0"), parseRunId("2x"), parseRunId("-1"), parseRunId("9".repeat(20))]).toEqual([2, null, null, null, null]);
  expect([parseHost(undefined), parseHost("fw-ot-01")]).toEqual([undefined, "fw-ot-01"]);
  for (const bad of ["", "a b", "a'--", "../x", "a".repeat(65), ["a", "b"]]) expect(parseHost(bad)).toBeNull();
  expect([parseFilter("P1"), parseFilter("bundle"), parseFilter("P5"), parseFilter("p1")]).toEqual(["P1", "bundle", null, null]);
  expect([parsePage(undefined), parsePage("3"), parsePage("0"), parsePage("1.5"), parsePage(["1", "2"])]).toEqual([1, 3, null, null, null]);
});

test("settings: only postgres and sample, postgres by default", () => {
  expect(readConfig({ CVE_INVENTORY: "/i.yaml" })).toEqual({ source: "postgres", inventoryPath: "/i.yaml" });
  expect(readConfig({ DASHBOARD_DATA: "sample" }).inventoryPath).toMatch(/plant-estate\.yaml$/);
  expect(() => readConfig({ DASHBOARD_DATA: "Sample" })).toThrow("DASHBOARD_DATA must be postgres or sample");
  expect(() => readConfig({})).toThrow("CVE_INVENTORY");
});

test("strips: by level for a plant, by zone otherwise, unknown assets last", () => {
  const plant = parseInventory("sector: ot\nhosts: [{id: a, purdue_level: 1}, {id: b}, {id: c, purdue_level: 3.5}, {id: d, purdue_level: 4}]");
  expect(strips(plant, ["x"]).map((s) => [s.title, s.name, s.assets.map((a) => a.id)])).toEqual([
    ["4", "Business", ["d"]], ["3.5", "OT DMZ", ["c"]], ["1", "Control", ["a"]], ["No level", null, ["b"]],
    ["Other", "Not in the inventory", ["x"]],
  ]);
  const bank = parseInventory("hosts: [{id: a, zone: internal}, {id: b, zone: lab}, {id: c, zone: internet}]");
  expect(strips(bank, []).map((s) => s.title)).toEqual(["internet", "internal", "lab"]);
  expect(() => parseInventory("hosts: 3")).toThrow("no list of hosts");
});
