import type { ReactNode } from "react";
import { getDb } from "@/db";
import { dataTime } from "@/db/queries";
import { readConfig } from "@/lib/config";
import { getInventory } from "@/lib/estate";
import { dateTime } from "@/lib/format";

/** Header and main area of every page. */
export async function Shell({ current, children }: { current?: "overview" | "assets"; children: ReactNode }) {
  const at = await dataTime(await getDb());
  const nav = (href: string, name: string, active: boolean) => (
    <a href={href} aria-current={active ? "page" : undefined}>
      {name}
    </a>
  );
  return (
    <>
      <header className="top">
        <p className="brand">
          <strong>CVE triage</strong> {getInventory().organisation}
        </p>
        <nav aria-label="Pages">
          {nav("/", "Overview", current === "overview")}
          {nav("/assets", "Assets", current === "assets")}
        </nav>
        <p className="state">
          {readConfig().source === "sample" && <strong className="sample">Sample data</strong>}
          <span>{at ? `Read-only, data of ${dateTime(at)}` : "Read-only, no successful run yet"}</span>
        </p>
      </header>
      <main>{children}</main>
    </>
  );
}
