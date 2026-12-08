# syntax=docker/dockerfile:1.7

# -----------------------------------------------------------------------------
# Stage 1: Base Node 24 + pnpm via Corepack
# -----------------------------------------------------------------------------
FROM node:24-slim AS base

ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"

RUN corepack enable && corepack prepare pnpm@11.24.0 --activate

WORKDIR /app

# -----------------------------------------------------------------------------
# Stage 2: Install dependencies & build all workspace packages
# -----------------------------------------------------------------------------
FROM base AS builder

ENV CI=true

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/shared/package.json packages/shared/tsconfig.json ./packages/shared/
COPY packages/core/package.json packages/core/tsconfig.json ./packages/core/
COPY packages/web/package.json packages/web/tsconfig.json ./packages/web/
COPY packages/server/package.json packages/server/tsconfig.json ./packages/server/
COPY packages/sdk/package.json packages/sdk/tsconfig.json ./packages/sdk/
COPY packages/cli/package.json packages/cli/tsconfig.json ./packages/cli/
COPY packages/mcp/package.json packages/mcp/tsconfig.json ./packages/mcp/
COPY apps/desktop/package.json ./apps/desktop/

RUN pnpm install --frozen-lockfile --filter '!@keyveil/desktop'

COPY packages ./packages

RUN pnpm --filter @keyveil/shared build \
 && pnpm --filter @keyveil/core build \
 && pnpm --filter @keyveil/web build \
 && pnpm --filter @keyveil/server build \
 && pnpm --filter @keyveil/sdk build \
 && pnpm --filter @keyveil/cli build \
 && pnpm --filter @keyveil/mcp build

# Strip dev dependencies & build-only sources while keeping workspace symlinks intact
RUN pnpm prune --prod \
 && rm -rf packages/*/src packages/*/tsconfig.json \
           packages/web/index.html packages/web/public packages/web/vite.config.ts \
           packages/web/node_modules

# -----------------------------------------------------------------------------
# Stage 3: Minimal non-root runtime image
# -----------------------------------------------------------------------------
FROM node:24-slim AS runner

WORKDIR /app

# Create dedicated unprivileged system user and persistent vault data directory
RUN groupadd --system --gid 1001 keyveil \
 && useradd --system --uid 1001 --gid keyveil --home-dir /app --shell /usr/sbin/nologin keyveil \
 && mkdir -p /data \
 && chown keyveil:keyveil /data \
 && chmod 700 /data

# Keep /app owned by root:root (read-only to non-root keyveil UID 1001); only /data is writable
COPY --from=builder /app/package.json /app/pnpm-workspace.yaml ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages ./packages

# Expose CLI & MCP binaries on PATH for `docker exec keyveil keyveil doctor`
RUN chmod +x /app/packages/cli/dist/index.js /app/packages/mcp/dist/index.js \
 && ln -s /app/packages/cli/dist/index.js /usr/local/bin/keyveil \
 && ln -s /app/packages/mcp/dist/index.js /usr/local/bin/keyveil-mcp

ENV NODE_ENV=production
ENV TMPDIR=/tmp
ENV KEYVEIL_HOST=0.0.0.0
ENV KEYVEIL_PORT=4040
ENV KEYVEIL_DB_PATH=/data/keyveil.db

USER keyveil

VOLUME ["/data"]
EXPOSE 4040

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + (process.env.KEYVEIL_PORT || 4040) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

CMD ["node", "packages/server/dist/index.js"]
