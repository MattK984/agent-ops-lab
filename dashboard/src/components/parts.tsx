import type { ReactNode } from "react";
import { PRIORITIES, type Priority } from "@/lib/findings";

export type Totals = Record<Priority, number>;

export function noTotals(): Totals {
  return { P1: 0, P2: 0, P3: 0, P4: 0 };
}

export function sum(totals: Totals): number {
  return PRIORITIES.reduce((n, p) => n + totals[p], 0);
}

/** A priority, always written out. */
export function Chip({ priority, children }: { priority: Priority; children?: ReactNode }) {
  return (
    <span className={`chip ${priority.toLowerCase()}`}>
      {priority}
      {children}
    </span>
  );
}

/** Segments by priority. SVG, because the page allows no inline styles. `of` is the full length. */
export function Bar({ totals, of, label, className }: { totals: Totals; of: number; label: string; className: string }) {
  const gap = 0.4;
  const present = PRIORITIES.filter((p) => totals[p] > 0);
  const room = 100 - gap * Math.max(0, present.length - 1);
  const segments = present.map((p, i) => {
    const before = present.slice(0, i).reduce((n, q) => n + (totals[q] / of) * room, 0);
    return { p, x: before + i * gap, width: (totals[p] / of) * room };
  });
  return (
    <svg className={className} viewBox="0 0 100 10" preserveAspectRatio="none" role="img" aria-label={label}>
      {segments.map(({ p, x, width }) => (
        <rect key={p} className={`fill-${p.toLowerCase()}`} x={x.toFixed(3)} y="0" width={width.toFixed(3)} height="10" />
      ))}
    </svg>
  );
}

export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="facts">
      {rows
        .filter(([, value]) => value !== null && value !== undefined && value !== "")
        .map(([name, value]) => (
          <div key={name}>
            <dt>{name}</dt>
            <dd>{value}</dd>
          </div>
        ))}
    </dl>
  );
}

export function List({ items }: { items: string[] }) {
  if (items.length === 0) return null;
  return (
    <ul className="plain">
      {items.map((item, i) => (
        <li key={i}>{item}</li>
      ))}
    </ul>
  );
}

export function assetLink(hostId: string): string {
  return `/assets?host=${encodeURIComponent(hostId)}#asset`;
}

export function findingLink(cveId: string, hostId?: string): string {
  return `/findings/${encodeURIComponent(cveId)}${hostId ? `?host=${encodeURIComponent(hostId)}` : ""}`;
}

/** The flaw with its marks, as in every list of findings. */
export function Flaw({ finding }: { finding: { cveId: string; hostId: string; kev: boolean; needsReview: boolean } }) {
  return (
    <>
      <a className="id" href={findingLink(finding.cveId, finding.hostId)}>
        {finding.cveId}
      </a>
      {finding.kev && <span className="mark kev">Known exploited</span>}
      {finding.needsReview && <span className="mark">Needs review</span>}
    </>
  );
}
