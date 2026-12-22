// Starts the built server inside the container: node start.mjs
//   - accepts live data only
//   - stops by itself after DASHBOARD_MAX_SECONDS (default 7200)
//   - writes one line with the peak memory on every exit it can see: time limit, `docker stop`, refusal
import { readFileSync, writeSync } from "node:fs";

const MEMORY_PEAK = process.env.MEMORY_PEAK_FILE || "/sys/fs/cgroup/memory.peak";

function refuse(why) {
  writeSync(2, `dashboard: refusing to start: ${why}\n`);
  process.exit(1);
}

const source = process.env.DASHBOARD_DATA || "postgres";
if (source !== "postgres") refuse("this image serves live data only (DASHBOARD_DATA=postgres)");
const limit = process.env.DASHBOARD_MAX_SECONDS || "7200";
if (!/^[1-9]\d{0,5}$/.test(limit)) refuse("DASHBOARD_MAX_SECONDS must be 1 to 999999");

let reason = "exit";
process.on("exit", (code) => {
  let peak = "unknown";
  try {
    const bytes = Number(readFileSync(MEMORY_PEAK, "utf8"));
    if (bytes > 0) peak = (bytes / 1024 / 1024).toFixed(0);
  } catch {
    // no cgroup v2, or a kernel without memory.peak
  }
  // ops/dashboard.sh reads this line
  writeSync(1, `dashboard: stopped reason=${reason} exit=${code} peak_mib=${peak}\n`);
});

function stop(why) {
  reason = why;
  process.exit(0);
}
// Next would close slowly and hide the reason; every request is a read, so stopping at once is safe.
process.env.NEXT_MANUAL_SIG_HANDLE = "true";
process.on("SIGTERM", () => stop("stopped"));
process.on("SIGINT", () => stop("stopped"));
setTimeout(() => stop("time-limit"), Number(limit) * 1000);

await import("./server.js");
