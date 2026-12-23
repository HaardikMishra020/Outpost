# The Outpost gateway in one container: the website, sign-in, admin, and the agents' link,
# all on one port (3000). Agents use the sealed link (wss://<your address>/agent), so any HTTPS
# proxy in front (nginx, Caddy, a platform router) serves both: no second port to open.
#
#   docker compose up -d --build                (see docker-compose.yml)
#   docker build -t outpost-gateway .           (just the image)
#
# Your settings come from /config/outpost.env (mounted; read by Outpost itself, so nothing in
# it is expanded), never from the image. The ENV below is fixed for the container: a value set
# here wins over the file, so change one only with `environment:` / `docker run -e`.
# Data, the private CA and the audit log live in the /data volume: keep it, and back it up.

ARG NODE_VERSION=26.13.1

# ---------- build: everything, plus the agent bundles servers download ----------
FROM node:${NODE_VERSION}-bookworm-slim AS build
ARG PNPM_VERSION=11.29.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl xz-utils zip unzip \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g --no-fund --no-audit "pnpm@${PNPM_VERSION}"
WORKDIR /src
# Package manifests first, so dependencies are cached between source changes.
COPY pnpm-lock.yaml pnpm-workspace.yaml package.json .npmrc ./
COPY apps/agent/package.json apps/agent/
COPY apps/gateway/package.json apps/gateway/
COPY apps/web/package.json apps/web/
COPY packages/agent/package.json packages/agent/
COPY packages/shared/package.json packages/shared/
COPY spikes spikes
RUN pnpm install --frozen-lockfile
COPY . .
# The Node.js and git downloads (about 300 MB) are kept for the next build, and checked every time.
RUN --mount=type=cache,target=/var/cache/outpost-downloads \
    pnpm -r build \
 && OUTPOST_DOWNLOADS=/var/cache/outpost-downloads bash deploy/build-agent-bundles.sh /src/dist-bundles \
 && pnpm --filter @outpost/gateway deploy --prod --legacy /out/apps/gateway

# ---------- run: only what the gateway needs ----------
FROM node:${NODE_VERSION}-bookworm-slim
ENV NODE_ENV=production \
    OUTPOST_ENV_FILE=/config/outpost.env \
    OUTPOST_HOST=0.0.0.0 \
    OUTPOST_PORT=3000 \
    OUTPOST_AGENT_LINK=sealed \
    OUTPOST_DB=/data/outpost.db \
    OUTPOST_CA_DIR=/data/ca \
    OUTPOST_AUDIT_LOG=/data/logs/audit.jsonl \
    OUTPOST_WEB_DIR=/app/apps/web/out \
    OUTPOST_BUNDLE_DIR=/app/dist-bundles \
    OUTPOST_REQUIRE_2FA=true \
    OUTPOST_TRUST_PROXY=true \
    OUTPOST_TRUSTED_PROXIES=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
WORKDIR /app
COPY --from=build /out/apps/gateway apps/gateway
COPY --from=build /src/apps/web/out apps/web/out
COPY --from=build /src/dist-bundles dist-bundles
COPY --from=build /src/deploy/install-agent.sh /src/deploy/install-agent.ps1 deploy/
RUN mkdir -p /data/logs && chown -R node:node /data
USER node
VOLUME /data
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.OUTPOST_PORT||3000)+'/').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
CMD ["node", "--enable-source-maps", "apps/gateway/dist/main.js"]
