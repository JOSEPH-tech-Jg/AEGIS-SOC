# syntax=docker/dockerfile:1
# Multi-stage build for all AEGIS Node services (api, worker, collector)
# and the static web bundle. Build targets: api | worker | collector | web

# ---------- base: install + build the whole monorepo ----------
FROM node:22-slim AS base
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json .npmrc ./
COPY tsconfig.base.json ./
COPY packages ./packages
COPY apps ./apps
RUN npm ci --no-audit --no-fund || npm ci --no-audit --no-fund --legacy-peer-deps

# ---------- runtime base: compiled dist + production deps ----------
FROM node:22-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production
COPY --from=base /app ./
RUN npm run build
# prune dev deps after build (best-effort; keeps image small)
RUN npm prune --omit=dev --no-audit --no-fund 2>/dev/null || true

# ---------- api ----------
FROM runtime AS api
EXPOSE 4000
CMD ["node", "apps/api/dist/index.js"]

# ---------- worker ----------
FROM runtime AS worker
CMD ["node", "apps/worker/dist/index.js"]

# ---------- collector (simulation; run with AEGIS_SIMULATION_ENABLED=true) ----------
FROM runtime AS collector
CMD ["node", "apps/collector/dist/index.js", "--scenario", "all"]

# ---------- web (static SPA served by nginx) ----------
FROM nginx:1.27-alpine AS web
COPY infrastructure/docker/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=runtime /app/apps/web/dist /usr/share/nginx/html
EXPOSE 80
