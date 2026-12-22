import type { Metadata } from "next";
import { Bar, Flaw, assetLink, noTotals, sum } from "@/components/parts";
import { Shell } from "@/components/shell";
import { getDb } from "@/db";
import { firstOpenP1, lastMessage, newestRuns, openCounts, type Run } from "@/db/queries";
import { getInventory } from "@/lib/estate";
import { PRIORITIES, decidedBy, meaning, nextStep } from "@/lib/findings";
import { captionText, cost, count, cutAtWord, dateTime, duration, plural, score } from "@/lib/format";

export const metadata: Metadata = { title: "Overview" };

const SHOWN = 6;

function RunRow({ run }: { run: Run }) {
  const link = <a href={`/runs/${run.id}`}>{run.id}</a>;
  if (run.status !== "ok") {
    return (
      <tr>
        <th scope="row">{link}</th>
        <td colSpan={3}>{run.status}</td>
      </tr>
    );
  }
  return (
    <tr>
      <th scope="row">{link}</th>
      <td>ok</td>
      <td>{run.finishedAt ? duration(run.startedAt, run.finishedAt) : "not recorded"}</td>
      <td className="num">{cost(run.costUsd)}</td>
    </tr>
  );
}

export default async function Overview() {
  const db = await getDb();
  const [counts, first, runs, message] = await Promise.all([
    openCounts(db),
    firstOpenP1(db, SHOWN),
    newestRuns(db, 5),
    lastMessage(db),
  ]);
  const { ot, assets } = getInventory();
  const asset = new Map(assets.map((a) => [a.id, a]));

  const single = noTotals();
  const bundles = new Map<string, number>();
  let p1 = 0;
  for (const c of counts) {
    if (c.priority === "P1") p1 += c.n;
    if (c.bundled) bundles.set(c.hostId, (bundles.get(c.hostId) ?? 0) + c.n);
    else single[c.priority] += c.n;
  }
  const bundled = [...bundles.values()].reduce((a, b) => a + b, 0);
  const oneByOne = sum(single);
  const open = bundled + oneByOne;
  const hosts = new Set(counts.map((c) => c.hostId)).size;
  const now = ot ? "contain now" : "act on now";
  const label = PRIORITIES.map((p) => `${p} ${single[p]} ${meaning(p, ot)}`).join(", ");

  return (
    <Shell current="overview">
      <div className="lead">
        <div>
          <h1>{p1 === 0 ? `Nothing to ${now}` : `${plural(p1, "finding")} to ${now}`}</h1>
          <p>
            {open === 0
              ? "No open findings."
              : `${count(open)} open on ${plural(hosts, "asset")}` +
                (bundled > 0
                  ? `, ${count(bundled)} of them bundled on ${plural(bundles.size, "asset")}, ${count(oneByOne)} left one by one.`
                  : `, ${count(oneByOne)} to handle one by one.`)}
          </p>
        </div>
        <div>
          {oneByOne > 0 && <Bar className="bar" totals={single} of={oneByOne} label={`One by one: ${label}`} />}
          <ul className="legend">
            {PRIORITIES.map((p) => (
              <li key={p}>
                <span className={`swatch ${p.toLowerCase()}`} />
                <strong>{p}</strong> <span>{count(single[p])}</span>{" "}
                <span className="second">{meaning(p, ot)}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      <div className="columns overview">
        <section className="panel">
          <h2>{ot ? "Contain now" : "Act now"}</h2>
          {first.length === 0 ? (
            <p>No open P1.</p>
          ) : (
            <div className="scroll" tabIndex={0} role="region" aria-label="Open P1 findings">
              <table className="wide">
                <thead>
                  <tr>
                    <th scope="col">Flaw</th>
                    <th scope="col">Asset</th>
                    <th scope="col">CVSS</th>
                    <th scope="col">Decided by</th>
                    <th scope="col">Next step</th>
                  </tr>
                </thead>
                <tbody>
                  {first.map((f) => (
                    <tr key={`${f.cveId} ${f.hostId}`}>
                      <td>
                        <Flaw finding={f} />
                      </td>
                      <td>
                        <a className="id" href={assetLink(f.hostId)}>
                          {f.hostId}
                        </a>
                        <span className="second under">{asset.get(f.hostId)?.role ?? "not in the inventory"}</span>
                      </td>
                      <td className="num">{score(f.cvss)}</td>
                      <td>{decidedBy(f)}</td>
                      <td>{cutAtWord(nextStep(f))}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="second">
            {count(first.length)} of {count(p1)} shown. <a href="/assets">See the rest by asset</a>
          </p>
        </section>

        <div>
          {bundled > 0 && (
            <section>
              <h2>One update, {plural(bundled, "flaw")}</h2>
              <ul className="updates">
                {[...bundles].map(([host, n]) => (
                  <li key={host}>
                    <a className="id" href={`/assets?host=${encodeURIComponent(host)}&priority=bundle#asset`}>
                      {host}: {count(n)}
                    </a>
                    <span className="second under">
                      {asset.has(host)
                        ? (asset.get(host)?.patchWindow ?? "no patch window in the inventory")
                        : "not in the inventory"}
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}
          <section>
            <h2>Runs</h2>
            {runs.length === 0 ? (
              <p>No runs yet.</p>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th scope="col">Run</th>
                    <th scope="col">Result</th>
                    <th scope="col">Duration</th>
                    <th scope="col">Cost</th>
                  </tr>
                </thead>
                <tbody>
                  {runs.map((run) => (
                    <RunRow key={run.id} run={run} />
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </div>
      </div>

      {message && (
        <section className="message">
          <div>
            <h2>Last message sent</h2>
            <p className="second">What the operator got on Telegram.</p>
            {message.runIds.map((id) => (
              <p key={id}>
                <a href={`/runs/${id}`}>Open the digest of run {id}</a>
              </p>
            ))}
          </div>
          <div className="bubble">
            <p className="lines">{captionText(message.caption)}</p>
            <p className="second">{message.sentAt ? `Sent ${dateTime(message.sentAt)}` : "Sent"}</p>
          </div>
        </section>
      )}
    </Shell>
  );
}
