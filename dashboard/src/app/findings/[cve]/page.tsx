import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { Chip, Facts, List, assetLink, findingLink } from "@/components/parts";
import { Shell } from "@/components/shell";
import { getDb } from "@/db";
import {
  assessments,
  events,
  findingDetail,
  placesOf,
  riskDecision,
  type Assessment,
  type FindingEvent,
  type Place,
  type RiskDecision,
} from "@/db/queries";
import { getInventory } from "@/lib/estate";
import { PRIORITIES, decidedBy, nextStep, retiredReason, steps, trustText } from "@/lib/findings";
import { date, dateTime, day, score, software } from "@/lib/format";
import { levelText } from "@/lib/inventory";
import { parseCve, parseHost } from "@/lib/params";

export async function generateMetadata({ params }: PageProps<"/findings/[cve]">): Promise<Metadata> {
  return { title: parseCve((await params).cve) ?? "Not found" };
}

const MADE_UP = "Made-up decision for the demo";

function eventText(e: FindingEvent): string {
  const made = e.synthetic ? `. ${MADE_UP}` : "";
  switch (e.reason) {
    case "risk_accepted":
      return `Risk accepted until ${day(e.validUntil ?? "")} by ${e.actor}${made}`;
    case "acceptance_revoked":
      return `Risk acceptance revoked by ${e.actor}${made}`;
    case "analysis_approved":
      return `Assessment ${e.analysisId} approved by ${e.actor}${made}`;
    case "affected_again":
      return `Reopened in run ${e.runId}: the asset is affected again`;
    default:
      return `${e.event === "retired" ? "No longer open since" : "Reopened in"} run ${e.runId}: ${retiredReason(e.reason)}`;
  }
}

/** Newest first. In one run the events are written before the assessments. */
function history(list: Assessment[], changes: FindingEvent[]) {
  const rows = [
    ...list.map((a) => ({
      key: `a${a.id}`,
      at: a.at,
      late: 1,
      text: `Assessed in run ${a.runId}: ${a.finalPriority}. ${decidedBy(a)}`,
    })),
    ...changes.map((e) => ({ key: `e${e.id}`, at: e.at, late: 0, text: eventText(e) })),
  ];
  return rows.sort((a, b) => b.at.getTime() - a.at.getTime() || b.late - a.late);
}

function Places({ cve, places }: { cve: string; places: Place[] }) {
  const roles = new Map(getInventory().assets.map((a) => [a.id, a.role]));
  return (
    <Shell>
      <h1>{cve}</h1>
      <p>This flaw was found on {places.length} assets. Choose one.</p>
      <section className="panel narrow">
        <table>
          <thead>
            <tr>
              <th scope="col">Priority</th>
              <th scope="col">Asset</th>
              <th scope="col">State</th>
            </tr>
          </thead>
          <tbody>
            {places.map((p) => (
              <tr key={p.hostId}>
                <td>
                  <Chip priority={p.priority} />
                </td>
                <td>
                  <a className="id" href={findingLink(cve, p.hostId)}>
                    {p.hostId}
                  </a>
                  <span className="second under">{roles.has(p.hostId) ? roles.get(p.hostId) : "not in the inventory"}</span>
                </td>
                <td>{p.open ? "Open" : "No longer open"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </Shell>
  );
}

function Decision({ decision }: { decision: RiskDecision | null }) {
  return (
    <section className="panel">
      <h2>Risk decision</h2>
      {decision === null ? (
        <p>No risk decision stored.</p>
      ) : (
        <>
          <p>
            <strong>
              {decision.accepted ? `Accepted until ${day(decision.validUntil ?? "")}` : "Acceptance revoked"}
            </strong>
          </p>
          {decision.synthetic && <p className="note">{MADE_UP}</p>}
          <Facts
            rows={[
              ["Risk", decision.risk],
              ["Options", decision.options.length > 0 ? <List key="o" items={decision.options} /> : null],
              ["Note", decision.note],
              ["Decided by", decision.actor],
              ["Stored", dateTime(decision.at)],
            ]}
          />
          <p className="second">
            Check validity with <code>python -m cve_triage.explain</code>
          </p>
        </>
      )}
    </section>
  );
}

export default async function FindingPage({ params, searchParams }: PageProps<"/findings/[cve]">) {
  const cve = parseCve((await params).cve);
  const asked = parseHost((await searchParams)["host"]);
  if (cve === null || asked === null) notFound();
  const db = await getDb();
  const places = await placesOf(db, cve);
  if (asked === undefined && places.length > 1) return <Places cve={cve} places={places} />;
  const host = asked ?? places[0]?.hostId;
  const f = host === undefined ? null : await findingDetail(db, cve, host);
  if (host === undefined || f === null) notFound();

  const [list, changes, decision] = await Promise.all([
    assessments(db, cve, host),
    events(db, cve, host),
    riskDecision(db, cve, host),
  ]);
  const inventory = getInventory();
  const asset = inventory.assets.find((a) => a.id === host);
  const others = places.filter((p) => p.open && p.hostId !== host);

  return (
    <Shell>
      <p>
        <a href={assetLink(host)}>Back to {host}</a>
      </p>
      <h1>
        {cve} on {host}
      </h1>
      <p>
        First seen {date(f.firstSeen)}.{" "}
        {!f.open && f.retiredAt && (
          <strong>
            No longer open since {date(f.retiredAt)}: {retiredReason(f.retireReason)}.
          </strong>
        )}
        {f.needsReview && <strong> Needs review.</strong>}
      </p>
      {others.length > 0 && (
        <p>
          The same flaw is open on{" "}
          {others.map((p, i) => (
            <span key={p.hostId}>
              {i > 0 && ", "}
              <a href={findingLink(cve, p.hostId)}>
                {p.hostId} as {p.priority}
              </a>
            </span>
          ))}
          .
        </p>
      )}

      <h2>How it became {f.finalPriority}</h2>
      <ol className="steps">
        {steps(f, f.ruleReason, f.guardReasons, inventory.ot).map((step) => (
          <li key={step.name}>
            <h3>
              {step.name} {step.priority && <Chip priority={step.priority} />}
            </h3>
            <p>{step.text}</p>
          </li>
        ))}
      </ol>

      <div className="columns finding">
        <div>
          <section className="panel">
            {f.rationale !== null && (
              <>
                <h2>What the model wrote</h2>
                <p className="lines">{f.rationale}</p>
              </>
            )}
            <h2>Next step</h2>
            <p className="lines">{nextStep(f)}</p>
          </section>
          <section className="panel">
            <h2>The flaw</h2>
            <Facts
              rows={[
                ["CVSS", score(f.cvss)],
                ["Vector", f.vector],
                ["Known exploited", f.kevAdded ? `Since ${f.kevAdded}` : "No"],
                ["Software", <List key="s" items={f.software.map(software)} />],
                ["Trust tier", trustText(f.tier)],
                ["Model", f.route === "llm" ? f.model : "No model was asked"],
                ["Prompt", f.route === "llm" ? f.promptVersion : null],
              ]}
            />
            <h3>Published description</h3>
            <p className="lines">{f.description ?? "No description stored."}</p>
          </section>
          <section>
            <h2>Earlier cases the model was shown</h2>
            {f.earlierCases.length === 0 ? (
              <p>{f.route === "llm" ? "None." : "None, no model was asked."}</p>
            ) : (
              <div className="scroll" tabIndex={0} role="region" aria-label="Earlier cases">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Flaw</th>
                      <th scope="col">Asset</th>
                      <th scope="col">Priority</th>
                      <th scope="col">Trust</th>
                    </tr>
                  </thead>
                  <tbody>
                    {f.earlierCases.map((c, i) => {
                      const priority = PRIORITIES.find((p) => p === c.priority);
                      return (
                        <tr key={i}>
                          <td>
                            <a className="id" href={findingLink(c.cveId, c.hostId)}>
                              {c.cveId}
                            </a>
                          </td>
                          <td>{c.hostId}</td>
                          <td>{priority ? <Chip priority={priority} /> : "Not recorded"}</td>
                          <td>{trustText(c.tier)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
          <section>
            <h2>History</h2>
            <table>
              <thead>
                <tr>
                  <th scope="col">When</th>
                  <th scope="col">What</th>
                </tr>
              </thead>
              <tbody>
                {history(list, changes).map((row) => (
                  <tr key={row.key}>
                    <td>{dateTime(row.at)}</td>
                    <td>{row.text}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </div>
        <div>
          <Decision decision={decision} />
          <section className="panel">
            <h2>The asset</h2>
            {asset === undefined ? (
              <p>{host} is not in the inventory.</p>
            ) : (
              <Facts
                rows={[
                  ["Role", asset.role],
                  ["Plant level", asset.level === null ? null : levelText(asset.level)],
                  ["Zone", asset.zone],
                  ["If it fails", asset.ifItFails],
                  ["Controls", asset.controls.length > 0 ? <List key="c" items={asset.controls} /> : null],
                  ["Patch window", asset.patchWindow],
                ]}
              />
            )}
          </section>
        </div>
      </div>
    </Shell>
  );
}
