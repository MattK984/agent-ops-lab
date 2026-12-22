import { execFileSync } from "node:child_process";

/** The HTTP tests run against the built app, as it is deployed. */
export default function build(): void {
  execFileSync("npm", ["run", "--silent", "build"], {
    stdio: ["ignore", "ignore", "inherit"],
    env: { ...process.env, NODE_ENV: "production" },
  });
}
