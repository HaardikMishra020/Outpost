#!/usr/bin/env bash
# Build the prebuilt agent bundles that the gateway hands out to servers
# (sudo bash -c "$(curl -fsSL https://<gateway>/install-agent.sh)" install-agent --code ...).
#
#   pnpm install --frozen-lockfile && pnpm -r build
#   ./deploy/build-agent-bundles.sh [out-dir]          (default: dist-bundles)
#
# One bundle per system and CPU: .tar.gz for Linux and macOS, .zip for Windows (x64 and arm64 each), with:
#   apps/agent/         the compiled agent and only its production packages
#   node/bin/node       a pinned Node.js, checked against nodejs.org's SHA-256 list (Windows: node/node.exe)
#   git/                Windows only: a pinned portable git (MinGit), for undo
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
# From https://github.com/git-for-windows/git/releases
MINGIT_TAG=v2.56.1.windows.2
MINGIT_VERSION=2.56.1.2
MINGIT_x64="64-bit e9a9cad9be796c049d2bf709aadb728d85615011675b8e0c67548bda66f30d28"
MINGIT_arm64="arm64 84ae1d8b39131a6ad363004a3681cc9fa7490ce8eb82bc4f956fa047a2701caf"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$(mkdir -p "${1:-$SRC/dist-bundles}" && cd "${1:-$SRC/dist-bundles}" && pwd)"
VERSION=$(sed -n 's/^export const AGENT_VERSION = "\(.*\)";/\1/p' "$SRC/apps/agent/src/link.service.ts" | tr -d '\r')
[ -n "$VERSION" ] || { echo "no AGENT_VERSION found" >&2; exit 1; }
[ -f "$SRC/apps/agent/dist/main.js" ] && [ -f "$SRC/packages/agent/dist/index.js" ] && [ -f "$SRC/packages/shared/dist/index.js" ] ||
  { echo "build first: pnpm -r build" >&2; exit 1; }

for tool in curl tar xz zip unzip sha256sum; do command -v "$tool" >/dev/null || { echo "$tool is needed" >&2; exit 1; }; done
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "== The agent and its production packages"
# --legacy: workspace packages (@outpost/agent, @outpost/shared) are copied in, not linked.
(cd "$SRC" && pnpm --filter @outpost/agent-app deploy --prod --legacy "$WORK/app" >/dev/null)
# The same packages for Windows as plain folders: links need special rights there, and its paths are short.
(cd "$SRC" && pnpm --config.node-linker=hoisted --filter @outpost/agent-app deploy --prod --legacy "$WORK/app-flat" >/dev/null)
# What is left as links it doesn't use: command shortcuts, and this repository's other packages.
find "$WORK/app-flat" -type l -delete

# stage <app> <folder>: the agent and what every system gets.
stage() {
  local to=$2 pkg
  mkdir -p "$to/apps" "$to/mcp/git"
  mv "$1" "$to/apps/agent"
  # Only what runs: no sources, tests or TypeScript settings.
  # The workspace packages it uses come along whole: the same for them (dist and package.json stay).
  for pkg in "$to/apps/agent" "$to"/apps/agent/node_modules/.pnpm/@outpost+*/node_modules/@outpost/* "$to"/apps/agent/node_modules/@outpost/*; do
    if [ -L "$pkg" ] || [ ! -d "$pkg" ]; then continue; fi
    rm -rf "$pkg/src" "$pkg/test" "$pkg"/tsconfig*.json "$pkg"/vitest.config.* 2>/dev/null || true
  done
  # Command shortcuts and pnpm's notes: unused, and they name this build's temporary folder.
  find "$to" -name .bin -type d -prune -exec rm -rf {} +
  rm -f "$to/apps/agent/node_modules/.modules.yaml" "$to"/apps/agent/node_modules/.pnpm-workspace-state*.json
  cp "$SRC/mcp.json" "$to/mcp.json"
  cp "$SRC/mcp/git/requirements.lock" "$to/mcp/git/requirements.lock"
  echo "$VERSION" >"$to/VERSION"
  chmod 0644 "$to/mcp.json" "$to/mcp/git/requirements.lock" "$to/VERSION"
}
STAGE="$WORK/stage"
FLAT="$WORK/flat"
stage "$WORK/app" "$STAGE"
stage "$WORK/app-flat" "$FLAT"
cp "$SRC/deploy/outpost-agent.service" "$STAGE/outpost-agent.service"
chmod 0644 "$STAGE/outpost-agent.service"
[ -z "$(find "$FLAT" -type l -print -quit)" ] || { echo "the Windows bundle would hold links" >&2; exit 1; }
# Fail now, not on a server, if a workspace package wasn't copied in.
for dir in "$STAGE" "$FLAT"; do
  (cd "$dir/apps/agent" && node -e 'import("@outpost/agent").then(() => import("@outpost/shared")).then(() => console.log("packages resolve"))')
done

echo "== Node.js $NODE_VERSION"
curl -fsSL "https://nodejs.org/dist/v$NODE_VERSION/SHASUMS256.txt" -o "$WORK/SHASUMS256.txt"
# Everything from outside at once; each file is checked against its SHA-256 below before it is used.
# With OUTPOST_DOWNLOADS set to a folder, the files stay there for the next build (checked again each time).
DL=${OUTPOST_DOWNLOADS:-$WORK/downloads}
mkdir -p "$DL"
# check <sha256> <file>: a wrong file is removed, so the next build fetches it again.
check() { echo "$1  $DL/$2" | sha256sum -c - >/dev/null 2>&1 || { rm -f "$DL/$2"; echo "checksum mismatch for $2" >&2; exit 1; }; }
MINGIT_URL="https://github.com/git-for-windows/git/releases/download/$MINGIT_TAG/MinGit-$MINGIT_VERSION"
downloads=()
fetch() {
  [ ! -f "$DL/$2" ] || return 0
  (
    # A dropped download goes on from where it stopped.
    for _ in 1 2 3 4 5; do
      if curl -fsSL -C - "$1" -o "$DL/$2.part"; then mv "$DL/$2.part" "$DL/$2"; exit 0; fi
      sleep 2
    done
    exit 1
  ) &
  downloads+=($!)
}
for arch in $ARCHES; do
  for system in linux darwin; do fetch "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-$system-$arch.tar.xz" "node-v$NODE_VERSION-$system-$arch.tar.xz"; done
  fetch "https://nodejs.org/dist/v$NODE_VERSION/win-$arch/node.exe" "node-v$NODE_VERSION-win-$arch.exe"
done
fetch "$MINGIT_URL-${MINGIT_x64%% *}.zip" "mingit-$MINGIT_VERSION-x64.zip"
fetch "$MINGIT_URL-${MINGIT_arm64%% *}.zip" "mingit-$MINGIT_VERSION-arm64.zip"
for pid in ${downloads[@]+"${downloads[@]}"}; do wait "$pid" || { echo "a download failed" >&2; exit 1; }; done
manifest="{\"version\":\"$VERSION\",\"node\":\"$NODE_VERSION\",\"bundles\":{"
sep=""
add() { # <manifest key> <file name>
  local sha size
  sha=$(sha256sum "$OUT/$2" | cut -d' ' -f1)
  size=$(stat -c %s "$OUT/$2")
  echo "   $2  $sha  $((size / 1024 / 1024)) MB"
  manifest="$manifest$sep\"$1\":{\"file\":\"$2\",\"sha256\":\"$sha\",\"size\":$size}"
  sep=","
}
# Linux and macOS. In the manifest Linux keeps its plain names (x64, arm64).
for system in linux darwin; do for arch in $ARCHES; do
  tarball="node-v$NODE_VERSION-$system-$arch.tar.xz"
  check "$(awk -v f="$tarball" '$2 == f { print $1 }' "$WORK/SHASUMS256.txt")" "$tarball"
  rm -rf "$STAGE/node"
  mkdir -p "$STAGE/node/bin"
  tar -xJf "$DL/$tarball" -C "$WORK" "node-v$NODE_VERSION-$system-$arch/bin/node" "node-v$NODE_VERSION-$system-$arch/LICENSE"
  mv "$WORK/node-v$NODE_VERSION-$system-$arch/bin/node" "$STAGE/node/bin/node"
  mv "$WORK/node-v$NODE_VERSION-$system-$arch/LICENSE" "$STAGE/node/LICENSE"
  rm -rf "$WORK/node-v$NODE_VERSION-$system-$arch"

  name="outpost-agent-$VERSION-$system-$arch.tar.gz"
  # Same input, same bytes: fixed owner, times and order.
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-01-01 00:00Z' -C "$STAGE" -cf - . | gzip -9n >"$OUT/$name"
  if [ "$system" = linux ]; then add "$arch" "$name"; else add "$system-$arch" "$name"; fi
done; done

echo "== Windows, with git $MINGIT_VERSION"
mkdir -p "$FLAT/node"
cp "$STAGE/node/LICENSE" "$FLAT/node/LICENSE"
for arch in $ARCHES; do
  check "$(awk -v f="win-$arch/node.exe" '$2 == f { print $1 }' "$WORK/SHASUMS256.txt")" "node-v$NODE_VERSION-win-$arch.exe"
  cp "$DL/node-v$NODE_VERSION-win-$arch.exe" "$FLAT/node/node.exe"
  if [ "$arch" = x64 ]; then set -- $MINGIT_x64; else set -- $MINGIT_arm64; fi
  check "$2" "mingit-$MINGIT_VERSION-$arch.zip"
  rm -rf "$FLAT/git"
  unzip -q "$DL/mingit-$MINGIT_VERSION-$arch.zip" -d "$FLAT/git"

  name="outpost-agent-$VERSION-win-$arch.zip"
  rm -f "$OUT/$name"
  find "$FLAT" -exec touch -h -d '2026-01-01 00:00Z' {} +
  (cd "$FLAT" && find . -type f | LC_ALL=C sort | TZ=UTC zip -q -X -9 -@ "$OUT/$name")
  add "win-$arch" "$name"
done
echo "$manifest}}" >"$OUT/manifest.json"
echo "== Done: $OUT/manifest.json"
