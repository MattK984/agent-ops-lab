# Read-only dashboard. Built and run by ops/dashboard.sh through compose.yaml (service `dashboard`).
# Node 26 LTS (node:26-trixie-slim), pinned by digest.
FROM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS build
ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build && node container/assemble.mjs /image && mkdir -p /image/.next/cache

FROM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e
# The heap limit keeps the process below mem_limit in compose.yaml
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    NODE_OPTIONS=--max-old-space-size=256 \
    HOSTNAME=0.0.0.0 \
    PORT=3000
WORKDIR /app
COPY --from=build /image ./
USER node
CMD ["node", "start.mjs"]
