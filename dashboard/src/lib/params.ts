import { PRIORITIES, type Priority } from "@/lib/findings";

/** Every value from a URL passes one of these. `null` means: not valid, answer 404. */
type Raw = string | string[] | undefined;

const HOST = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const CVE = /^CVE-\d{4}-\d{4,12}$/;

export type Filter = Priority | "bundle";

export function parseCve(value: string): string | null {
  return CVE.test(value) ? value : null;
}

export function parseRunId(value: string): number | null {
  return /^[1-9]\d{0,14}$/.test(value) ? Number(value) : null;
}

export function parseHost(value: Raw): string | undefined | null {
  if (value === undefined) return undefined;
  return typeof value === "string" && HOST.test(value) ? value : null;
}

export function parseFilter(value: Raw): Filter | undefined | null {
  if (value === undefined) return undefined;
  if (value === "bundle") return value;
  return PRIORITIES.find((p) => p === value) ?? null;
}

export function parsePage(value: Raw): number | null {
  if (value === undefined) return 1;
  return typeof value === "string" && /^[1-9]\d{0,4}$/.test(value) ? Number(value) : null;
}
