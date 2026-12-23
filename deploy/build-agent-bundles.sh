#!/usr/bin/env bash
# Build the prebuilt agent bundles that the gateway hands out to servers
# (sudo bash -c "$(curl -fsSL https://<gateway>/install-agent.sh)" install-agent --code ...).
#
#   pnpm install --frozen-lockfile && pnpm -r build
#   ./deploy/build-agent-bundles.sh [out-dir]          (default: dist-bundles)
#
# Each bundle is one .tar.gz per CPU (linux-x64, linux-arm64) with:
#   apps/agent/         the compiled agent and only its production packages
#   node/bin/node       a pinned Node.js, checked against nodejs.org's SHA-256 list
#   mcp.json, mcp/git/  the extra MCP server's settings and pinned lock file
#                       (its Python packages are installed on the server, wheels only)
#   outpost-agent.service, VERSION
# and manifest.json lists every bundle with its SHA-256, which the gateway puts
# into install-agent.sh, so a server checks what it downloaded before using it.
# Runs on Linux (the bundle's file modes and links must be Linux ones).
set -euo pipefail
umask 022

NODE_VERSION=26.13.1
ARCHES="x64 arm64"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$(mkdir -p "${1:-$SRC/dist-bundles}" && cd "${1:-$SRC/dist-bundles}" && pwd)"
VERSION=$(sed -n 's/^export const AGENT_VERSION = "\(.*\)";/\1/p' "$SRC/apps/agent/src/link.service.ts" | tr -d '\r')
[ -n "$VERSION" ] || { echo "no AGENT_VERSION found" >&2; exit 1; }
[ -f "$SRC/apps/agent/dist/main.js" ] && [ -f "$SRC/packages/agent/dist/index.js" ] && [ -f "$SRC/packages/shared/dist/index.js" ] ||
  { echo "build first: pnpm -r build" >&2; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "== The agent and its production packages"
# --legacy: workspace packages (@outpost/agent, @outpost/shared) are copied in, not linked.
(cd "$SRC" && pnpm --filter @outpost/agent-app deploy --prod --legacy "$WORK/app" >/dev/null)
STAGE="$WORK/stage"
mkdir -p "$STAGE/apps" "$STAGE/mcp/git"
mv "$WORK/app" "$STAGE/apps/agent"
# Only what runs: no sources, tests or TypeScript settings.
rm -rf "$STAGE/apps/agent/src" "$STAGE/apps/agent/test" "$STAGE/apps/agent"/tsconfig*.json "$STAGE/apps/agent"/vitest.config.* 2>/dev/null || true
# The workspace packages it uses come along whole: keep only what runs (dist, package.json).
for pkg in "$STAGE"/apps/agent/node_modules/.pnpm/@outpost+*/node_modules/@outpost/*; do
  rm -rf "$pkg/src" "$pkg/test" "$pkg"/tsconfig*.json "$pkg"/vitest.config.* 2>/dev/null || true
done
cp "$SRC/mcp.json" "$STAGE/mcp.json"
cp "$SRC/mcp/git/requirements.lock" "$STAGE/mcp/git/requirements.lock"
cp "$SRC/deploy/outpost-agent.service" "$STAGE/outpost-agent.service"
echo "$VERSION" >"$STAGE/VERSION"
chmod 0644 "$STAGE/mcp.json" "$STAGE/mcp/git/requirements.lock" "$STAGE/outpost-agent.service" "$STAGE/VERSION"
# Fail now, not on a server, if a workspace package wasn't copied in.
(cd "$STAGE/apps/agent" && node -e 'import("@outpost/agent").then(() => import("@outpost/shared")).then(() => console.log("packages resolve"))')

echo "== Node.js $NODE_VERSION"
curl -fsSL "https://nodejs.org/dist/v$NODE_VERSION/SHASUMS256.txt" -o "$WORK/SHASUMS256.txt"
manifest="{\"version\":\"$VERSION\",\"node\":\"$NODE_VERSION\",\"bundles\":{"
sep=""
for arch in $ARCHES; do
  tarball="node-v$NODE_VERSION-linux-$arch.tar.xz"
  curl -fsSL "https://nodejs.org/dist/v$NODE_VERSION/$tarball" -o "$WORK/$tarball"
  (cd "$WORK" && grep " $tarball\$" SHASUMS256.txt | sha256sum -c - >/dev/null) || { echo "checksum mismatch for $tarball" >&2; exit 1; }
  rm -rf "$STAGE/node"
  mkdir -p "$STAGE/node/bin"
  tar -xJf "$WORK/$tarball" -C "$WORK" "node-v$NODE_VERSION-linux-$arch/bin/node" "node-v$NODE_VERSION-linux-$arch/LICENSE"
  mv "$WORK/node-v$NODE_VERSION-linux-$arch/bin/node" "$STAGE/node/bin/node"
  mv "$WORK/node-v$NODE_VERSION-linux-$arch/LICENSE" "$STAGE/node/LICENSE"
  rm -rf "$WORK/node-v$NODE_VERSION-linux-$arch"

  name="outpost-agent-$VERSION-linux-$arch.tar.gz"
  # Same input, same bytes: fixed owner, times and order.
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-01-01 00:00Z' -C "$STAGE" -cf - . | gzip -9n >"$OUT/$name"
  sha=$(sha256sum "$OUT/$name" | cut -d' ' -f1)
  size=$(stat -c %s "$OUT/$name")
  echo "   $name  $sha  $((size / 1024 / 1024)) MB"
  manifest="$manifest$sep\"$arch\":{\"file\":\"$name\",\"sha256\":\"$sha\",\"size\":$size}"
  sep=","
done
echo "$manifest}}" >"$OUT/manifest.json"
echo "== Done: $OUT/manifest.json"
