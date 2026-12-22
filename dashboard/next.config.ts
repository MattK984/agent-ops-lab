import type { NextConfig } from "next";

const config: NextConfig = {
  output: "standalone",
  outputFileTracingRoot: import.meta.dirname,
  turbopack: { root: import.meta.dirname },
  // PGlite is a dev dependency for sample mode. It never reaches the production image.
  serverExternalPackages: ["pg", "@electric-sql/pglite", "@electric-sql/pglite-pgvector"],
  outputFileTracingExcludes: {
    "/**": ["node_modules/@electric-sql/**", "seed/**", "design/**", "tests/**", "src/**"],
  },
  // `npm run typecheck` covers the same and the tests. Twice would double the memory of the build.
  typescript: { ignoreBuildErrors: true },
  poweredByHeader: false,
  devIndicators: false,
  // No image optimiser endpoint: the pages have no images.
  images: { unoptimized: true },
  headers: async () => [
    {
      source: "/:path*",
      headers: [
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "Referrer-Policy", value: "no-referrer" },
        { key: "Cache-Control", value: "no-store" },
      ],
    },
  ],
};

export default config;
