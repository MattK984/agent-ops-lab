import path from "node:path";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: { alias: { "@": path.join(import.meta.dirname, "src") } },
  test: {
    include: ["src/**/*.test.ts", "tests/**/*.test.ts"],
    globalSetup: "tests/build.ts",
    testTimeout: 20_000,
    hookTimeout: 60_000,
    // Every sample server holds a database in memory (about 500 MB)
    maxWorkers: 2,
  },
});
