import { readFileSync } from "node:fs";
import { parse } from "yaml";

export interface Asset {
  id: string;
  role: string | null;
  zone: string | null;
  level: number | null;
  ifItFails: string | null;
  wayIn: string | null;
  controls: string[];
  patchWindow: string | null;
}

export interface Inventory {
  organisation: string;
  ot: boolean;
  assets: Asset[];
}

export interface Strip {
  key: string;
  title: string;
  name: string | null;
  assets: Asset[];
}

const LEVEL_NAMES: Record<string, string> = {
  "5": "Enterprise",
  "4": "Business",
  "3.5": "OT DMZ",
  "3": "Site operations",
  "2": "Supervision",
  "1": "Control",
  "0": "Process",
};
const ZONES = ["internet", "dmz", "internal", "restricted"];

function text(value: unknown): string | null {
  if (typeof value !== "string" && typeof value !== "number") return null;
  return String(value).trim().replace(/\s+/g, " ") || null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseInventory(yaml: string): Inventory {
  const doc: unknown = parse(yaml);
  if (!isRecord(doc) || !Array.isArray(doc["hosts"])) throw new Error("the inventory has no list of hosts");
  const assets = doc["hosts"].map((host: unknown): Asset => {
    const id = isRecord(host) ? text(host["id"]) : null;
    if (!isRecord(host) || !id) throw new Error("an inventory host has no id");
    const controls = host["compensating_controls"];
    const level = host["purdue_level"];
    return {
      id,
      role: text(host["role"]),
      zone: text(host["zone"]),
      level: typeof level === "number" ? level : null,
      ifItFails: text(host["safety_impact"]),
      wayIn: text(host["conduit"]),
      controls: Array.isArray(controls) ? controls.map(text).filter((c) => c !== null) : [],
      patchWindow: text(host["patch_window"]),
    };
  });
  return { organisation: text(doc["organisation"]) ?? "Unnamed estate", ot: doc["sector"] === "ot", assets };
}

export function loadInventory(file: string): Inventory {
  return parseInventory(readFileSync(/* turbopackIgnore: true */ file, "utf8"));
}

export function levelText(level: number): string {
  const name = LEVEL_NAMES[String(level)];
  return name ? `${level}, ${name}` : String(level);
}

/** The strips of the Assets page: by Purdue level for a plant, else by zone. `unlisted` are the
 * assets with open findings that the inventory does not have. */
export function strips(inventory: Inventory, unlisted: string[]): Strip[] {
  const groups = new Map<string, Strip>();
  for (const asset of inventory.assets) {
    const key = inventory.ot ? asset.level?.toString() : asset.zone;
    const title = key ?? (inventory.ot ? "No level" : "No zone");
    const strip = groups.get(title) ?? {
      key: title,
      title,
      name: inventory.ot && key ? (LEVEL_NAMES[key] ?? null) : null,
      assets: [],
    };
    strip.assets.push(asset);
    groups.set(title, strip);
  }
  const rank = (strip: Strip): number => {
    if (inventory.ot) return strip.assets[0]?.level != null ? -strip.assets[0].level : 1;
    const at = ZONES.indexOf(strip.key);
    return at < 0 ? ZONES.length : at;
  };
  const out = [...groups.values()].sort((a, b) => rank(a) - rank(b));
  if (unlisted.length > 0) {
    out.push({ key: "unlisted", title: "Other", name: "Not in the inventory", assets: unlisted.map(unknownAsset) });
  }
  return out;
}

export function unknownAsset(id: string): Asset {
  return { id, role: null, zone: null, level: null, ifItFails: null, wayIn: null, controls: [], patchWindow: null };
}
