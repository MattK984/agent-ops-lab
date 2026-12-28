import type { SeedRow } from "@/db/sample";

/** Texts that must appear in no response body. */
export const LEAKS = {
  rejected: "LEAK-REJECTED-OUTPUT",
  modelError: "LEAK-MODEL-ERROR",
  runError: "LEAK-RUN-ERROR",
  trace: "LEAK-TRACE",
  document: "LEAK-DOCUMENT",
  url: "leak-url.example",
};
export const SCRIPT = "<script>alert('x')</script>";
export const LINK = "[click here](https://evil.example/path)";

const at = (minute: number) => `2026-12-20T10:${String(minute).padStart(2, "0")}:00+00:00`;

export const runRow = (id: number, more: Record<string, unknown> = {}): SeedRow => ({
  t: "runs",
  r: {
    id, status: "ok", started_at: at(id), finished_at: at(id + 1), window_start: at(0), window_end: at(1), cost_usd: 0.01,
    langsmith_trace: LEAKS.trace, ...more,
  },
});

export const cveRow = (id: string, more: Record<string, unknown> = {}): SeedRow => ({
  t: "cves",
  r: { cve_id: id, cvss_score: 7.5, cvss_vector: "CVSS:3.1/AV:N", kev_added: null, description: `About ${id}`, ...more },
});

let nextId = 1;
export function analysisRow(cve: string, host: string, more: Record<string, unknown> = {}, evidence: Record<string, unknown> = {}): SeedRow {
  const id = nextId++;
  return {
    t: "analyses",
    r: {
      id, run_id: 1, cve_id: cve, host_id: host, rule_priority: "P2", final_priority: "P2", guard_result: "passed",
      needs_review: false, model: "test:model", prompt_version: "assess-test", created_at: at(2),
      rationale: `Reasoning on ${cve}`, recommended_action: `Do something about ${cve}`, langsmith_run_id: LEAKS.trace,
      ...more,
      evidence: {
        route: "llm", model_priority: "P2", rule_reason: "CVSS 7.5 >= 7.0", guard_reasons: ["agrees with rule floor"],
        recalled: [], cpes: ["cpe:2.3:a:ptc:kepware_kepserverex:6.11.718.0:*:*:*:*:*:*:*"], ...evidence,
      },
    },
  };
}

const RULE = { model: "rule-only", recommended_action: null };
const REJECTED = { guard_result: "rejected", needs_review: true };
const rejectedOutput = { rejected_output: { rationale: LEAKS.rejected, recommended_action: LEAKS.rejected } };

/** One flaw per row of the "Decided by" table, all on opc-gw-01: [CVE, expected text, analysis]. */
export const DECIDED: [string, string, SeedRow][] = (
  [
    ["Monthly update, by rule", { ...RULE }, { route: "bundle", model_priority: null }],
    ["Rule only, waiting for the model", { ...RULE, needs_review: true }, { route: "cap", model_priority: null }],
    ["Rule only", { ...RULE }, { route: "rule-only", model_priority: null }],
    [
      "No usable model answer, rule stands",
      { ...REJECTED, recommended_action: null },
      { model_priority: null, model_error: LEAKS.modelError, guard_reasons: [`no usable model output (${LEAKS.modelError})`, "rule priority P2 stands"] },
    ],
    [
      "Model answer rejected, rule stands",
      // rows from before the agent's own fix still carry the rejected text in the columns
      { ...REJECTED, rationale: LEAKS.rejected, recommended_action: LEAKS.rejected },
      { ...rejectedOutput, model_priority: LEAKS.rejected, guard_reasons: [`invalid priority '${LEAKS.rejected}'`, "rule priority P2 stands"] },
    ],
    [
      "Guard reset to P1",
      { guard_result: "corrected", rule_priority: "P1", final_priority: "P1" },
      { model_priority: "P2", guard_reasons: ["lowered without citing a compensating control", "reset to rule priority P1"] },
    ],
    ["Model raised from P2", { final_priority: "P1" }, { model_priority: "P1" }],
    ["Model lowered from P2", { final_priority: "P3" }, { model_priority: "P3" }],
    ["Agrees with rule", {}, {}],
  ] as [string, Record<string, unknown>, Record<string, unknown>][]
).map(([text, row, evidence], i) => {
  const cve = `CVE-2026-100${i + 1}`;
  return [cve, text, analysisRow(cve, "opc-gw-01", row, evidence)];
});

const event = (id: number, cve: string, host: string, more: Record<string, unknown>): SeedRow => ({
  t: "finding_events",
  r: { id, cve_id: cve, host_id: host, created_at: at(20 + id), ...more },
});

/** The special cases of the spec that the sample data does not contain (plant inventory). */
export const CASES: SeedRow[] = [
  runRow(1),
  runRow(2, { finished_at: "2026-12-20T11:30:00+00:00" }),
  runRow(3, { status: "failed", error: LEAKS.runError, cost_usd: null }),
  ...DECIDED.map(([cve]) => cveRow(cve)),
  ...DECIDED.map(([, , row]) => row),
  // retired, then a decision that must not hide it
  cveRow("CVE-2026-2001"),
  analysisRow("CVE-2026-2001", "hist-01"),
  event(1, "CVE-2026-2001", "hist-01", { event: "retired", reason: "host_removed", run_id: 2 }),
  // retired and open again
  cveRow("CVE-2026-2007"),
  analysisRow("CVE-2026-2007", "hist-01"),
  event(2, "CVE-2026-2007", "hist-01", { event: "retired", reason: "not_affected", run_id: 2 }),
  event(3, "CVE-2026-2007", "hist-01", { event: "reopened", reason: "affected_again", run_id: 2 }),
  event(4, "CVE-2026-2007", "hist-01", {
    event: "decision", reason: "risk_accepted", actor: "A. Person", valid_until: "2027-02-01",
    rationale: { options: ["Wait"], risk: "Some risk", note: null, synthetic: false }, recorded_by: null,
  }),
  event(5, "CVE-2026-2007", "hist-01", {
    event: "decision", reason: "acceptance_revoked", actor: "A. Person",
    rationale: { options: [], risk: null, note: "No longer needed", synthetic: false }, recorded_by: null,
  }),
  // on an asset that is not in the inventory; order within P1: known exploited, score, no score last
  cveRow("CVE-2026-2002", { cvss_score: null }),
  analysisRow("CVE-2026-2002", "ghost-01", { final_priority: "P1", rule_priority: "P1" }, { model_priority: "P1" }),
  cveRow("CVE-2026-2003", { cvss_score: 5.0, kev_added: "2026-12-01" }),
  analysisRow("CVE-2026-2003", "ghost-01", { final_priority: "P1", rule_priority: "P1" }, { model_priority: "P1" }),
  // hostile text everywhere
  cveRow("CVE-2026-2004", { description: `${SCRIPT} ${LINK}` }),
  analysisRow("CVE-2026-2004", "tape-01", { rationale: `${SCRIPT} ${LINK}`, recommended_action: `Isolate it ${SCRIPT}` }),
  // stored actions with a URL
  cveRow("CVE-2026-2005"),
  analysisRow("CVE-2026-2005", "tape-01", { recommended_action: `Install HTTPS://${LEAKS.url}/fix now` }),
  cveRow("CVE-2026-2006"),
  analysisRow("CVE-2026-2006", "tape-01", { recommended_action: `See ${LEAKS.url}` }, {
    guard_reasons: ["agrees with rule floor", "recommended_action contains a URL: withheld, needs review"],
  }),
  {
    t: "digests",
    r: {
      id: 1, run_id: 1,
      markdown: [
        "# CVE triage digest · run 1", "", SCRIPT, "", LINK, "", "![pixel](https://evil.example/pixel.png)", "",
        "[CVE-2026-2004](https://nvd.nist.gov/vuln/detail/CVE-2026-2004)", "",
        "[fake](https://nvd.nist.gov.evil.example/) [user](https://nvd.nist.gov@evil.example/) [js](javascript:alert(1))", "",
        `- opc-gw-01 CVE-2026-1004 P2: no usable model output (${LEAKS.modelError} (nested) text); rule priority P2 stands`, "",
        `_Trace: LangSmith run \`${LEAKS.trace}\` · prompt p · model m_`, "",
      ].join("\n"),
    },
  },
  {
    t: "notifications",
    r: {
      id: 1, kind: "daily", ref_ids: [1], status: "sent", message_id: 1, sent_at: at(10), filename: "f.md",
      document: LEAKS.document, last_error: LEAKS.document,
      caption: `<b>Old &amp; sent</b> &lt;script&gt;alert(1)&lt;/script&gt; ${SCRIPT} <a href="https://evil.example/">here</a> ${LINK}`,
    },
  },
  { t: "notifications", r: { id: 2, kind: "daily", ref_ids: [2], status: "pending", filename: "f.md", document: LEAKS.document, caption: "Not sent yet" } },
  { t: "notifications", r: { id: 3, kind: "watch", ref_ids: [1], status: "sent", message_id: 2, sent_at: at(12), filename: "f.md", document: LEAKS.document, caption: "Weekly watch" } },
];

/** A quiet bank: no P1, nothing bundled, no message. */
export const QUIET: SeedRow[] = [runRow(1), cveRow("CVE-2026-3001"), analysisRow("CVE-2026-3001", "web-ob-01")];
