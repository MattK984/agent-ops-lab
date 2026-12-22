// Collect what the production image needs: node container/assemble.mjs <target directory>
// Next's standalone output plus the static files and the starter, without PGlite: it is a dev
// dependency, but Next copies it because the code can load it in sample mode.
import { cpSync, readdirSync, rmSync } from "node:fs";
import path from "node:path";

const target = process.argv[2];
if (!target) throw new Error("usage: node container/assemble.mjs <target directory>");

cpSync(".next/standalone", target, { recursive: true, verbatimSymlinks: true });
cpSync(".next/static", path.join(target, ".next/static"), { recursive: true });
cpSync("container/start.mjs", path.join(target, "start.mjs"));

const pglite = readdirSync(target, { recursive: true })
  .map(String)
  .filter((entry) => path.basename(entry) === "@electric-sql");
for (const entry of pglite) rmSync(path.join(target, entry), { recursive: true });
