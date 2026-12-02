# syntax=docker/dockerfile:1.7

# ---------- 1. build the TypeScript app ----------
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

# ---------- 2. fetch the agy (Antigravity CLI) Linux binary ----------
# Pinned release + SHA-512 taken from the official installer manifest
#   https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/linux_<arch>.json
# (the same source https://antigravity.google/cli/install.sh uses). Bump all four args together.
FROM debian:bookworm-slim AS agy
ARG TARGETARCH
ARG AGY_URL_AMD64=https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.20-6722198040346624/linux-x64/cli_linux_x64.tar.gz
ARG AGY_SHA512_AMD64=18f3e9fde2aa605762b1b0950915fa6675ec19c2fbc207119ef20b1e8ff02ff6a85e5c7b90e3db44004127dc32bd0b5da717284624d339b7c559a143a30f2f4c
ARG AGY_URL_ARM64=https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.20-6722198040346624/linux-arm/cli_linux_arm64.tar.gz
ARG AGY_SHA512_ARM64=03b1ead36217ab57eb10ab7ddeb2957133da12011b8b579786419a35c51a94757a66240af2cbd0e6de20a29020f9c8447d46baf8e812330f3f351e247f3755df
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "${TARGETARCH:-amd64}" in \
      amd64) url="$AGY_URL_AMD64"; sha="$AGY_SHA512_AMD64" ;; \
      arm64) url="$AGY_URL_ARM64"; sha="$AGY_SHA512_ARM64" ;; \
      *) echo "unsupported arch: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/agy.tar.gz "$url"; \
    echo "$sha  /tmp/agy.tar.gz" | sha512sum -c -; \
    tar -xzf /tmp/agy.tar.gz -C /tmp antigravity; \
    install -m 0755 /tmp/antigravity /usr/local/bin/agy; \
    rm -f /tmp/agy.tar.gz /tmp/antigravity

# ---------- 3. runtime ----------
FROM node:22-bookworm-slim AS runtime
# tini: PID 1 that forwards signals and reaps orphaned agy children.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tini \
 && rm -rf /var/lib/apt/lists/*

COPY --from=agy /usr/local/bin/agy /usr/local/bin/agy
COPY --chmod=0755 docker/bin/ /usr/local/bin/

WORKDIR /app
COPY --from=build --chown=root:root /app/node_modules ./node_modules
COPY --from=build --chown=root:root /app/dist ./dist
COPY --chown=root:root package.json ./

# Non-root: the built-in "node" user (uid 1000) owns only the data volumes.
RUN mkdir -p /workspace /data/accounts /data/files \
 && chown -R node:node /workspace /data \
 && chmod 0700 /data/accounts /data/files

# AGY_CLI_FORCE_FILE_TOKEN_STORAGE: no keyring daemon in a container, so agy keeps its tokens
#   in files under each account's HOME (= the accounts volume).
# AGY_CLI_DISABLE_AUTO_UPDATE: the binary is root-owned and pinned; agy must not self-update.
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8080 \
    WORKSPACE_DIR=/workspace \
    ACCOUNTS_DIR=/data/accounts \
    FILES_DIR=/data/files \
    AGY_BIN=/usr/local/bin/agy \
    AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true \
    AGY_CLI_DISABLE_AUTO_UPDATE=true

USER node
VOLUME ["/workspace", "/data/accounts", "/data/files"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "dist/server.js"]
