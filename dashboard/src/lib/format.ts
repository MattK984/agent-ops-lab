const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const BERLIN = new Intl.DateTimeFormat("en-GB", {
  timeZone: "Europe/Berlin",
  year: "numeric",
  month: "numeric",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});

/** "22 Dec 2026" and "17:27" in Europe/Berlin. */
function berlin(time: Date): { date: string; clock: string } {
  const part = Object.fromEntries(BERLIN.formatToParts(time).map((p) => [p.type, p.value]));
  return {
    date: `${Number(part["day"])} ${MONTHS[Number(part["month"]) - 1]} ${part["year"]}`,
    clock: `${part["hour"]}:${part["minute"]}`,
  };
}

export function dateTime(time: Date): string {
  const t = berlin(time);
  return `${t.date}, ${t.clock}`;
}

export function date(time: Date): string {
  return berlin(time).date;
}

/** A calendar day from the database, "2027-01-16" as "16 Jan 2027". */
export function day(iso: string): string {
  const [year, month, dayOfMonth] = iso.split("-").map(Number);
  return `${dayOfMonth} ${MONTHS[(month ?? 1) - 1]} ${year}`;
}

export function count(n: number): string {
  return n.toLocaleString("en-US");
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${count(n)} ${n === 1 ? one : many}`;
}

export function duration(from: Date, to: Date): string {
  const seconds = Math.max(0, Math.round((to.getTime() - from.getTime()) / 1000));
  if (seconds < 60) return `${seconds} s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ${seconds % 60} s`;
  return `${Math.floor(seconds / 3600)} h ${Math.floor((seconds % 3600) / 60)} min`;
}

export function cost(usd: number | null): string {
  return usd === null ? "not recorded" : `$${usd.toFixed(4)}`;
}

export function score(cvss: number | null): string {
  return cvss === null ? "no score" : cvss.toFixed(1);
}

/** Cut at a word so that the result, with its ellipsis, has at most `max` characters. */
export function cutAtWord(text: string, max = 160): string {
  const s = text.trim().replace(/\s+/g, " ");
  if (s.length <= max) return s;
  const head = s.slice(0, max);
  const space = head.lastIndexOf(" ");
  return `${(space > 0 ? head.slice(0, space) : head.slice(0, max - 1)).replace(/[\s,;:]+$/, "")}…`;
}

/** "cpe:2.3:a:siemens:simatic_wincc:7.5:sp2:…" as "siemens simatic wincc 7.5 sp2". */
export function software(cpe: string): string {
  const parts = cpe.split(/(?<!\\):/);
  if (parts[0] !== "cpe" || parts.length < 6) return cpe;
  return parts
    .slice(3, 7)
    .filter((p) => p !== "*" && p !== "-")
    .map((p) => p.replace(/\\(.)/g, "$1").replaceAll("_", " "))
    .join(" ");
}

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
const TELEGRAM_TAG =
  /<\/?(?:b|strong|i|em|u|ins|s|strike|del|code|pre|a|blockquote|span|tg-spoiler|tg-emoji|br)(?:\s[^<>]*)?\/?>/gi;

/** The text of a message caption. Telegram's formatting tags go; anything else in angle brackets
 * was never formatting and stays visible as text. */
export function captionText(html: string): string {
  return html.replace(TELEGRAM_TAG, "").replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,4});/gi, (all, name: string) => {
    if (!name.startsWith("#")) return ENTITIES[name.toLowerCase()] ?? all;
    const code = /^#x/i.test(name) ? Number.parseInt(name.slice(2), 16) : Number(name.slice(1));
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : all;
  });
}
