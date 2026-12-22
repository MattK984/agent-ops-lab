import path from "node:path";

export type DataSource = "postgres" | "sample";

export interface Config {
  source: DataSource;
  inventoryPath: string;
}

/** Settings from the environment. Throws one plain line for a value that must stop the start. */
export function readConfig(env: Record<string, string | undefined> = process.env): Config {
  const source = env["DASHBOARD_DATA"] || "postgres";
  if (source !== "postgres" && source !== "sample") {
    throw new Error("DASHBOARD_DATA must be postgres or sample");
  }
  const inventory = env["CVE_INVENTORY"];
  if (inventory) return { source, inventoryPath: inventory };
  if (source === "postgres") throw new Error("CVE_INVENTORY must name the inventory file");
  return { source, inventoryPath: path.join(repoRoot(), "agents/cve_triage/inventory/plant-estate.yaml") };
}

/** The checkout around dashboard/. Only sample mode and the tests read files from it. */
export function repoRoot(): string {
  return path.resolve(/* turbopackIgnore: true */ process.cwd(), "..");
}
