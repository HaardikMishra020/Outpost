#!/usr/bin/env bash
# Install or update Outpost on a Linux server. Run as root from an unpacked copy
# of the repository (not from /opt/outpost):
#
#   sudo ./deploy/install.sh
#
# What it does:
#   - creates the limited system user "outpost" (no login shell, no sudo) for the gateway;
#     the agent runs as root with broad access, narrowed by permissions (plan step 8);
#   - builds as that user (package install scripts never run as root), in a temp folder;
#   - installs the result read-only (root-owned) in /opt/outpost;
#   - installs the pinned Git MCP server from wheels only (nothing is built from source);
#   - creates /var/lib/outpost and /var/log/outpost for the gateway (outpost only), with the
#     agent's own folders inside them (root only), and /srv/outpost/main, the first workspace;
#   - creates /etc/outpost/outpost.env from a template the first time (root:outpost, 0640);
#   - installs the hardened systemd unit and the outpost-admin helper;
#   - restarts the service if it is configured, keeping the previous version if the new one fails to start.
#
# Re-run it to update. Set OUTPOST_NO_SYSTEMD=1 to skip the service (e.g. in a container).
set -euo pipefail
umask 022

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP=/opt/outpost
DATA=/var/lib/outpost
LOGS=/var/log/outpost
WORK=/srv/outpost
ETC=/etc/outpost
ENV_FILE=$ETC/outpost.env
PNPM_VERSION=11.29.0

say() { printf '\n== %s\n' "$*"; }
die() { printf 'install: %s\n' "$*" >&2; exit 1; }

# ---------- checks ----------
[ "$(id -u)" = 0 ] || die "run as root (sudo ./deploy/install.sh)"
[ "$(uname -s)" = Linux ] || die "this installer is for Linux"
[ -f "$SRC/pnpm-lock.yaml" ] && [ -f "$SRC/deploy/outpost.service" ] || die "run it from an unpacked copy of the repository"
case "$SRC" in "$APP" | "$APP"/*) die "run it from the source copy, not from $APP" ;; esac

NODE=$(command -v node) || die "Node.js 24 or newer is needed (node not found)"
major=$("$NODE" -p 'process.versions.node.split(".")[0]')
[ "$major" -ge 24 ] || die "Node.js 24 or newer is needed (found $("$NODE" --version))"
command -v git >/dev/null || die "git is needed (undo uses it): apt install git"
PY=$(command -v python3) || die "python3 is needed (for the Git MCP server)"
"$PY" -c 'import sys, venv, ensurepip; sys.exit(sys.version_info < (3, 10))' 2>/dev/null ||
  die "Python 3.10+ with venv is needed: apt install python3-venv"
command -v bwrap >/dev/null ||
  say "Note: bubblewrap is not installed, so project programs can't run in the sandbox (system commands still can). To add it: apt install bubblewrap"
if ! command -v pnpm >/dev/null || [ "$(pnpm --version)" != "$PNPM_VERSION" ]; then
  say "Installing pnpm $PNPM_VERSION"
  npm install -g --no-fund --no-audit "pnpm@$PNPM_VERSION" >/dev/null
fi
PNPM=$(command -v pnpm)

# ---------- user and folders ----------
if ! id outpost >/dev/null 2>&1; then
  say "Creating the system user outpost"
  useradd --system --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin outpost
fi
install -d -o outpost -g outpost -m 0750 "$DATA" "$LOGS"
install -d -o root -g root -m 0700 "$DATA/agent" "$LOGS/agent"
install -d -o root -g root -m 0755 "$WORK" "$WORK/main"
# Before step 8 the agent ran as outpost, with its files next to the gateway's: move them in.
for f in agent.db agent.db-wal agent.db-shm snapshots identity; do
  if [ -e "$DATA/$f" ] && [ ! -e "$DATA/agent/$f" ]; then mv "$DATA/$f" "$DATA/agent/$f" && chown -R root:root "$DATA/agent/$f"; fi
done
if [ -e "$LOGS/agent-audit.jsonl" ] && [ ! -e "$LOGS/agent/audit.jsonl" ]; then mv "$LOGS/agent-audit.jsonl" "$LOGS/agent/audit.jsonl" && chown root:root "$LOGS/agent/audit.jsonl"; fi
install -d -o root -g outpost -m 0750 "$ETC"

# ---------- build, as outpost ----------
say "Building as the outpost user"
BUILD=$(mktemp -d /var/tmp/outpost-build.XXXXXX)
# The build's home (pnpm store, caches) sits next to it: Next.js refuses a workspace that contains the home folder.
BHOME=$(mktemp -d /var/tmp/outpost-home.XXXXXX)
trap 'rm -rf "$BUILD" "$BHOME" "$APP.new"' EXIT
tar -C "$SRC" \
  --exclude=./.git --exclude=node_modules --exclude=./data --exclude=./logs \
  --exclude=./.env --exclude='./.env.*' --exclude=./.dev-credentials --exclude='./mcp/*/.venv' \
  --exclude=dist --exclude=out --exclude=.next \
  -cf - . | tar -C "$BUILD" -xf -
cp "$SRC/.env.example" "$BUILD/.env.example" 2>/dev/null || true
chown -R outpost:outpost "$BUILD" "$BHOME"
runuser -u outpost -- env -i PATH="$(dirname "$NODE"):$(dirname "$PNPM"):/usr/bin:/bin" HOME="$BHOME" CI=true \
  sh -c "cd '$BUILD' && '$PNPM' install --frozen-lockfile --config.confirmModulesPurge=false && '$PNPM' build" ||
  die "the build failed; nothing was changed"

# ---------- install, read-only ----------
say "Installing into $APP"
rm -rf "$APP.new"
cp -a "$BUILD/." "$APP.new/"
chown -R root:root "$APP.new"
chmod -R u+rwX,go+rX,go-w "$APP.new"
# The Git MCP server: wheels only, so no package code runs while installing.
"$PY" -m venv "$APP.new/mcp/git/.venv"
"$APP.new/mcp/git/.venv/bin/python" -m pip install --quiet --disable-pip-version-check --no-cache-dir \
  --only-binary=:all: -r "$APP.new/mcp/git/requirements.lock" ||
  die "the Git MCP server did not install; nothing was changed"

# ---------- configuration (first time only) ----------
if [ ! -f "$ENV_FILE" ]; then
  say "Writing $ENV_FILE (fill it in)"
  install -o root -g outpost -m 0640 /dev/null "$ENV_FILE"
  cat >"$ENV_FILE" <<'ENV'
# Outpost settings. Paths for the database, snapshots and audit log are set in
# the systemd unit. Keep this file root:outpost, mode 0640: it holds the gateway key.

# Your air_ key for the AI gateway.
AI_GATEWAY_KEY=

# The first admin, created on the very first start only. Make the hash with: outpost-admin hash-password
OUTPOST_USERNAME=
OUTPOST_PASSWORD_HASH=

# What the agent may reach: the whole system (/), narrowed by permissions. To keep it
# to some folders, list them (comma-separated), e.g. OUTPOST_SCOPE=/srv,/var/www
OUTPOST_SCOPE=/
# Secrets it may read after all (absolute paths; it never reads them by default), e.g. /srv/app/.env
OUTPOST_SECRETS_ALLOW=
# The first workspace (a starting folder, not a cage).
OUTPOST_ALLOWED_ROOT=/srv/outpost/main

# Outpost listens on this machine only; a tunnel or VPN brings browsers to it.
OUTPOST_HOST=127.0.0.1
OUTPOST_PORT=3000
# The tunnel's https address, e.g. https://outpost.example.ts.net (turns on Secure cookies).
OUTPOST_PUBLIC_ORIGINS=
# true behind a tunnel or proxy on this machine, so each browser's own address counts for the login limit.
OUTPOST_TRUST_PROXY=false
# Where passkey signatures for approvals may come from: the same https address as above.
# Add a passkey: outpost-admin passkey-code <username>, then Account -> Passkeys for approvals.
OUTPOST_APPROVAL_ORIGINS=

# Commands: system commands run on the server (bash), each line checked and approved: auto, off.
OUTPOST_SHELL=auto
# Project programs (python, pip, pytest...) and long-running ones run in a bubblewrap sandbox: auto, off.
# An admin turns commands on per workspace. Sites a workspace may let sandboxed commands reach (HTTPS only):
OUTPOST_COMMAND_SANDBOX=auto
OUTPOST_COMMAND_HOSTS=pypi.org,files.pythonhosted.org
ENV
fi
chown root:outpost "$ENV_FILE"
chmod 0640 "$ENV_FILE"

# ---------- helper for the operator ----------
install -o root -g root -m 0755 /dev/stdin /usr/local/sbin/outpost-admin <<HELPER
#!/bin/sh
# outpost-admin hash-password
# outpost-admin set-password <username> [--admin | --reset-2fa]
# outpost-admin passkey-code <username>      a one-time code to add a passkey for approvals
# outpost-admin passkeys [remove <id>]        the passkeys the agent trusts
# outpost-admin enrol <code> [--replace]      enrol the agent with a code from the admin page
# Runs Outpost's own scripts with the server's settings: the gateway's as the outpost user, the agent's as root.
usage="usage: outpost-admin hash-password | set-password <username> [--admin | --reset-2fa] | passkey-code <username> | passkeys [remove <id>] | enrol <code> [--replace]"
cmd=\$1
[ -n "\$cmd" ] && shift
case "\$cmd" in
  hash-password | set-password)
    exec runuser -u outpost -- env OUTPOST_ENV_FILE=$ENV_FILE OUTPOST_DB=$DATA/outpost.db \\
      OUTPOST_AUDIT_LOG=$LOGS/audit.jsonl \\
      $NODE $APP/apps/gateway/scripts/\$cmd.mjs "\$@" ;;
  passkey-code | passkeys | enrol)
    exec env OUTPOST_ENV_FILE=$ENV_FILE OUTPOST_AGENT_DB=$DATA/agent/agent.db \\
      OUTPOST_SNAPSHOTS_DIR=$DATA/agent/snapshots OUTPOST_AGENT_AUDIT_LOG=$LOGS/agent/audit.jsonl \\
      OUTPOST_AGENT_IDENTITY_DIR=$DATA/agent/identity OUTPOST_AGENT_ENROL_FILE=$DATA/agent-enrol \\
      $NODE $APP/apps/agent/dist/main.js \$cmd "\$@" ;;
  *) echo "\$usage" >&2; exit 1 ;;
esac
HELPER

# ---------- swap in the new version ----------
configured() { grep -Eq '^AI_GATEWAY_KEY=.+' "$ENV_FILE" && { [ -f "$DATA/outpost.db" ] || grep -Eq '^OUTPOST_PASSWORD_HASH=.+' "$ENV_FILE"; }; }
has_systemd() { [ -z "${OUTPOST_NO_SYSTEMD:-}" ] && [ -d /run/systemd/system ]; }

if has_systemd; then
  # The gateway and the agent, both on this server until the gateway moves (plan step 8).
  for unit in outpost outpost-agent; do
    sed "s#@NODE@#$NODE#" "$SRC/deploy/$unit.service" >/etc/systemd/system/$unit.service
  done
  systemctl daemon-reload
  systemctl enable outpost outpost-agent >/dev/null 2>&1
  systemctl stop outpost-agent outpost 2>/dev/null || true
fi
rm -rf "$APP.old"
[ -d "$APP" ] && mv "$APP" "$APP.old"
mv "$APP.new" "$APP"

if has_systemd && configured; then
  say "Starting outpost"
  systemctl start outpost outpost-agent
  sleep 3
  if ! systemctl is-active --quiet outpost || ! systemctl is-active --quiet outpost-agent; then
    journalctl -u outpost -u outpost-agent -n 30 --no-pager || true
    if [ -d "$APP.old" ]; then
      echo "The new version did not start; putting the previous one back." >&2
      rm -rf "$APP.failed" && mv "$APP" "$APP.failed" && mv "$APP.old" "$APP"
      systemctl start outpost outpost-agent || true
    fi
    die "outpost did not start (see the log above)"
  fi
fi
rm -rf "$APP.old"

say "Done"
echo "Code: $APP (read-only)   Data: $DATA   Audit log: $LOGS   Workspaces: $WORK   Settings: $ENV_FILE"
if ! configured; then
  cat <<NEXT

Next:
  1. sudo outpost-admin hash-password        (copy the line it prints)
  2. sudo editor $ENV_FILE                    (AI_GATEWAY_KEY, OUTPOST_USERNAME, OUTPOST_PASSWORD_HASH)
  3. sudo systemctl start outpost outpost-agent && systemctl status outpost outpost-agent
NEXT
fi
