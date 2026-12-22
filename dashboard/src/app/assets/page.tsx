import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { Bar, Chip, Facts, Flaw, List, noTotals, sum, type Totals } from "@/components/parts";
import { Shell } from "@/components/shell";
import { getDb } from "@/db";
import { openCounts, openOnAsset, type Count } from "@/db/queries";
import { getInventory } from "@/lib/estate";
import { PRIORITIES } from "@/lib/findings";
import { count, plural, score } from "@/lib/format";
import { strips, unknownAsset, type Asset } from "@/lib/inventory";
import { parseFilter, parseHost, parsePage, type Filter } from "@/lib/params";

export const metadata: Metadata = { title: "Assets" };

const PAGE_SIZE = 25;

interface HostCounts {
  /** Open P1, bundled or not. */
  p1: number;
  single: Totals;
  bundled: number;
}

function byHost(counts: Count[]): Map<string, HostCounts> {
  const out = new Map<string, HostCounts>();
  for (const c of counts) {
    const host = out.get(c.hostId) ?? { p1: 0, single: noTotals(), bundled: 0 };
    if (c.priority === "P1") host.p1 += c.n;
    if (c.bundled) host.bundled += c.n;
    else host.single[c.priority] += c.n;
    out.set(c.hostId, host);
  }
  return out;
}

const NONE: HostCounts = { p1: 0, single: noTotals(), bundled: 0 };

function Tile({ asset, counts, longest, open }: { asset: Asset; counts: HostCounts; longest: number; open: boolean }) {
  const n = sum(counts.single);
  const label = PRIORITIES.filter((p) => counts.single[p] > 0)
    .map((p) => `${p} ${counts.single[p]}`)
    .join(", ");
  return (
    <li>
      <a
        className={open ? "tile open" : "tile"}
        href={`/assets?host=${encodeURIComponent(asset.id)}#asset`}
        aria-current={open ? "true" : undefined}
      >
        <span className="name">
          <strong>{asset.id}</strong>
          {counts.p1 > 0 && <Chip priority="P1"> {counts.p1}</Chip>}
        </span>
        <span className="second">{asset.role}</span>
        <span className="length">
          {n > 0 && <Bar className="small-bar" totals={counts.single} of={longest} label={label} />}
          <span>{n}</span>
        </span>
      </a>
    </li>
  );
}

async function OpenAsset({
  asset,
  listed,
  counts,
  filter,
  page,
}: {
  asset: Asset;
  listed: boolean;
  counts: HostCounts;
  filter: Filter | undefined;
  page: number;
}) {
  const single = sum(counts.single);
  const total = filter === "bundle" ? counts.bundled : filter ? counts.single[filter] : single;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  if (page > pages) notFound();
  const rows = await openOnAsset(await getDb(), asset.id, filter, PAGE_SIZE, (page - 1) * PAGE_SIZE);
  const link = (to: { filter?: Filter | undefined; page?: number }) =>
    `/assets?host=${encodeURIComponent(asset.id)}` +
    (to.filter ? `&priority=${to.filter}` : "") +
    (to.page && to.page > 1 ? `&page=${to.page}` : "") +
    "#asset";
  const tab = (name: string, value: Filter | undefined, n: number) => (
    <li key={name}>
      <a href={link({ filter: value })} aria-current={filter === value ? "true" : undefined}>
        {name} <span className="second">{count(n)}</span>
      </a>
    </li>
  );
  return (
    <section className="panel" id="asset" aria-labelledby="asset-name">
      <h2 className="big" id="asset-name">
        {asset.id}
      </h2>
      <p className="second">{listed ? asset.role : "not in the inventory"}</p>
      <dl className="counts">
        {PRIORITIES.map((p) => (
          <div key={p}>
            <dt>{p}</dt>
            <dd>{counts.single[p]}</dd>
          </div>
        ))}
      </dl>
      {counts.bundled > 0 && (
        <p className="note">
          Plus {plural(counts.bundled, "bundled flaw")} fixed by one monthly update.{" "}
          <a href={link({ filter: "bundle" })}>List them</a>
        </p>
      )}
      <h3>{filter === "bundle" ? "Bundled findings" : "Findings, one by one"}</h3>
      <nav aria-label="Filter by priority">
        <ul className="filter">
          {tab("All", undefined, single)}
          {PRIORITIES.map((p) => tab(p, p, counts.single[p]))}
          {counts.bundled > 0 && tab("Bundled", "bundle", counts.bundled)}
        </ul>
      </nav>
      {rows.length === 0 ? (
        <p>No open findings{filter ? " in this list" : ""}.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th scope="col">Priority</th>
              <th scope="col">Flaw</th>
              <th scope="col">CVSS</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((f) => (
              <tr key={f.cveId}>
                <td>
                  <Chip priority={f.finalPriority} />
                </td>
                <td>
                  <Flaw finding={f} />
                </td>
                <td className="num">{score(f.cvss)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {pages > 1 && (
        <nav className="pages" aria-label="Pages of the list">
          {page > 1 && <a href={link({ filter, page: page - 1 })}>Previous</a>}
          <span>
            Page {page} of {pages}
          </span>
          {page < pages && <a href={link({ filter, page: page + 1 })}>Next</a>}
        </nav>
      )}
      <Facts
        rows={[
          ["If it fails", asset.ifItFails],
          ["Way in", asset.wayIn],
          ["Controls in place", asset.controls.length > 0 ? <List key="c" items={asset.controls} /> : null],
          ["Patch window", asset.patchWindow],
        ]}
      />
    </section>
  );
}

export default async function Assets({ searchParams }: PageProps<"/assets">) {
  const params = await searchParams;
  const host = parseHost(params["host"]);
  const filter = parseFilter(params["priority"]);
  const page = parsePage(params["page"]);
  if (host === null || filter === null || page === null) notFound();

  const inventory = getInventory();
  const counts = byHost(await openCounts(await getDb()));
  const listed = new Map(inventory.assets.map((a) => [a.id, a]));
  const unlisted = [...counts.keys()].filter((id) => !listed.has(id));
  const ids = [...listed.keys(), ...unlisted].sort();
  const openId =
    host ?? ids.reduce<string | undefined>((best, id) => {
      if (best === undefined) return id;
      return (counts.get(id)?.p1 ?? 0) > (counts.get(best)?.p1 ?? 0) ? id : best;
    }, undefined);
  if (host !== undefined && !ids.includes(host)) notFound();
  const longest = Math.max(1, ...[...counts.values()].map((c) => sum(c.single)));

  return (
    <Shell current="assets">
      <div className="title">
        <h1>Where the open findings sit</h1>
        <ul className="legend">
          {PRIORITIES.map((p) => (
            <li key={p}>
              <span className={`swatch ${p.toLowerCase()}`} />
              {p}
            </li>
          ))}
          <li className="second">Bar length: findings one by one, without bundled ones</li>
        </ul>
      </div>
      <div className="columns assets">
        <div className="strips">
          {strips(inventory, unlisted).map((strip) => (
            <section key={strip.key} className="strip">
              <h2>
                {strip.title}
                {strip.name && <span className="second">{strip.name}</span>}
              </h2>
              <ul>
                {strip.assets.map((asset) => (
                  <Tile
                    key={asset.id}
                    asset={asset}
                    counts={counts.get(asset.id) ?? NONE}
                    longest={longest}
                    open={asset.id === openId}
                  />
                ))}
              </ul>
            </section>
          ))}
        </div>
        {openId !== undefined && (
          <OpenAsset
            asset={listed.get(openId) ?? unknownAsset(openId)}
            listed={listed.has(openId)}
            counts={counts.get(openId) ?? NONE}
            filter={filter}
            page={page}
          />
        )}
      </div>
    </Shell>
  );
}
