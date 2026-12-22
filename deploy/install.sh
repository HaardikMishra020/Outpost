#!/usr/bin/env bash
# Install or update the Outpost gateway (the website, sign-in, admin and the
# agents' link) on a Linux server, e.g. an EC2 instance. Run as root from an
# unpacked copy of the repository (not from /opt/outpost):
#
#   sudo ./deploy/install.sh --domain outpost.example.com
#
# What it does:
#   - creates the limited system user "outpost" (no login shell, no sudo);
#   - builds as that user (package install scripts never run as root), in a temp folder,
#     and builds the agent bundles servers download (deploy/build-agent-bundles.sh);
#   - installs the result read-only (root-owned) in /opt/outpost;
#   - creates /var/lib/outpost (database, CA) and /var/log/outpost (audit log), outpost only;
#   - creates /etc/outpost/gateway.env the first time (root:outpost, 0640), with 2FA required;
#   - with --domain: installs Caddy for the website's HTTPS (Let's Encrypt), and agents dial
#     wss://<domain>:3001 straight to the gateway, which checks their client certificates;
#   - installs the hardened systemd unit and the outpost-admin helper;
#   - restarts the service if it is configured, keeping the previous version if the new one fails.
#
# Servers get the agent with the one-line command on the admin page (Server card).
# Re-run this to update. Set OUTPOST_NO_SYSTEMD=1 to skip the service (e.g. in a container).
set -euo pipefail
umask 022

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP=/opt/outpost
DATA=/var/lib/outpost
LOGS=/var/log/outpost
ETC=/etc/outpost
ENV_FILE=$ETC/gateway.env
PNPM_VERSION=11.29.0
AGENT_PORT=3001

say() { printf '\n== %s\n' "$*"; }
die() { printf 'install: %s\n' "$*" >&2; exit 1; }

DOMAIN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN=${2:-}; shift 2 ;;
    *) die "unknown option $1 (usage: install.sh [--domain outpost.example.com])" ;;
  esac
done
if [ -n "$DOMAIN" ] && ! [[ "$DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]]; then
  die "--domain: not a domain name: $DOMAIN"
fi

# ---------- checks ----------
[ "$(id -u)" = 0 ] || die "run as root (sudo ./deploy/install.sh)"
[ "$(uname -s)" = Linux ] || die "this installer is for Linux"
[ -f "$SRC/pnpm-lock.yaml" ] && [ -f "$SRC/deploy/outpost.service" ] || die "run it from an unpacked copy of the repository"
case "$SRC" in "$APP" | "$APP"/*) die "run it from the source copy, not from $APP" ;; esac

NODE=$(command -v node) || die "Node.js 24 or newer is needed (node not found)"
major=$("$NODE" -p 'process.versions.node.split(".")[0]')
[ "$major" -ge 24 ] || die "Node.js 24 or newer is needed (found $("$NODE" --version))"
for tool in curl xz tar gzip sha256sum; do command -v "$tool" >/dev/null || die "$tool is needed (for the agent bundles): apt install curl xz-utils"; done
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
install -d -o root -g outpost -m 0750 "$ETC"
# Before step 9 the gateway and agent shared outpost.env; the gateway's settings are now gateway.env.
if [ -f "$ETC/outpost.env" ] && [ ! -f "$ENV_FILE" ]; then mv "$ETC/outpost.env" "$ENV_FILE"; fi

# ---------- build, as outpost ----------
say "Building as the outpost user (the gateway, the website and the agent bundles)"
BUILD=$(mktemp -d /var/tmp/outpost-build.XXXXXX)
# The build's home (pnpm store, caches) sits next to it: Next.js refuses a workspace that contains the home folder.
BHOME=$(mktemp -d /var/tmp/outpost-home.XXXXXX)
trap 'rm -rf "$BUILD" "$BHOME" "$APP.new"' EXIT
tar -C "$SRC" \
  --exclude=./.git --exclude=node_modules --exclude=./data --exclude=./logs \
  --exclude=./.env --exclude='./.env.*' --exclude=./.dev-credentials --exclude='./mcp/*/.venv' \
  --exclude=dist --exclude=out --exclude=.next --exclude=./dist-bundles \
  -cf - . | tar -C "$BUILD" -xf -
cp "$SRC/.env.example" "$BUILD/.env.example" 2>/dev/null || true
chown -R outpost:outpost "$BUILD" "$BHOME"
runuser -u outpost -- env -i PATH="$(dirname "$NODE"):$(dirname "$PNPM"):/usr/bin:/bin" HOME="$BHOME" CI=true \
  sh -c "cd '$BUILD' && '$PNPM' install --frozen-lockfile --config.confirmModulesPurge=false && '$PNPM' build && bash deploy/build-agent-bundles.sh" ||
  die "the build failed; nothing was changed"

# ---------- install, read-only ----------
say "Installing into $APP"
rm -rf "$APP.new"
cp -a "$BUILD/." "$APP.new/"
chown -R root:root "$APP.new"
chmod -R u+rwX,go+rX,go-w "$APP.new"

# ---------- configuration (first time only) ----------
if [ ! -f "$ENV_FILE" ]; then
  say "Writing $ENV_FILE (fill it in)"
  install -o root -g outpost -m 0640 /dev/null "$ENV_FILE"
  if [ -n "$DOMAIN" ]; then
    origin="https://$DOMAIN"
    agent_url="wss://$DOMAIN:$AGENT_PORT/agent"
    agent_host=0.0.0.0
    proxy=true
  else
    origin=""
    agent_url=""
    agent_host=127.0.0.1
    proxy=false
  fi
  cat >"$ENV_FILE" <<ENV
# Outpost gateway settings. Paths for the database, CA and audit log are set in
# the systemd unit. This file is the only place the AI key lives: agents on the
# servers have none, and ask this gateway to call the AI for them.

# Your air_ key for the AI gateway. Its IP allow-list needs only this machine's address.
AI_GATEWAY_KEY=

# The first admin, created on the very first start only. Make the hash with: outpost-admin hash-password
OUTPOST_USERNAME=
OUTPOST_PASSWORD_HASH=

# Every account must turn on two-factor sign-in before it can do anything else.
OUTPOST_REQUIRE_2FA=true

# The website listens on this machine only; Caddy (or a tunnel) brings browsers to it over HTTPS.
OUTPOST_HOST=127.0.0.1
OUTPOST_PORT=3000
# The https address people open, e.g. https://outpost.example.com (turns on Secure cookies,
# and is written into the agents' install command and their passkey settings).
OUTPOST_PUBLIC_ORIGINS=$origin
# true behind Caddy or a tunnel on this machine, so each browser's own address counts for the login limit.
OUTPOST_TRUST_PROXY=$proxy

# Agents dial in here with mutual TLS, ending at the gateway itself (not at Caddy), so their
# client certificates are checked. Open this port in the firewall / security group.
OUTPOST_AGENT_HOST=$agent_host
OUTPOST_AGENT_PORT=$AGENT_PORT
# The address agents use (written into enrolment codes and this gateway's certificate).
OUTPOST_AGENT_PUBLIC_URL=$agent_url
ENV
fi
# Gateways from before the key moved here: add the line to fill in.
if ! grep -q '^AI_GATEWAY_KEY=' "$ENV_FILE"; then
  printf '\n# Your air_ key for the AI gateway (agents on the servers have none; they ask this gateway).\nAI_GATEWAY_KEY=\n' >>"$ENV_FILE"
fi
chown root:outpost "$ENV_FILE"
chmod 0640 "$ENV_FILE"

# ---------- Caddy: HTTPS for the website ----------
if [ -n "$DOMAIN" ]; then
  if ! command -v caddy >/dev/null; then
    say "Installing Caddy (HTTPS for the website)"
    { DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq caddy >/dev/null; } ||
      die "Caddy did not install (apt install caddy); install it, then run this again"
  fi
  install -d -m 0755 /etc/caddy
  sed "s#@DOMAIN@#$DOMAIN#g" "$SRC/deploy/Caddyfile" >/etc/caddy/Caddyfile.new && mv /etc/caddy/Caddyfile.new /etc/caddy/Caddyfile
fi

# ---------- helper for the operator ----------
install -o root -g root -m 0755 /dev/stdin /usr/local/sbin/outpost-admin <<HELPER
#!/bin/sh
# outpost-admin hash-password
# outpost-admin set-password <username> [--admin | --reset-2fa]
# Runs the gateway's own scripts as the outpost user, with the server's settings.
# (On a server with an agent, its helper is outpost-agent.)
usage="usage: outpost-admin hash-password | set-password <username> [--admin | --reset-2fa]"
cmd=\$1
[ -n "\$cmd" ] && shift
case "\$cmd" in
  hash-password | set-password)
    exec runuser -u outpost -- env OUTPOST_ENV_FILE=$ENV_FILE OUTPOST_DB=$DATA/outpost.db \\
      OUTPOST_AUDIT_LOG=$LOGS/audit.jsonl \\
      $NODE $APP/apps/gateway/scripts/\$cmd.mjs "\$@" ;;
  *) echo "\$usage" >&2; exit 1 ;;
esac
HELPER

# ---------- swap in the new version ----------
configured() { [ -f "$DATA/outpost.db" ] || grep -Eq '^OUTPOST_PASSWORD_HASH=.+' "$ENV_FILE"; }
has_systemd() { [ -z "${OUTPOST_NO_SYSTEMD:-}" ] && [ -d /run/systemd/system ]; }

if has_systemd; then
  sed "s#@NODE@#$NODE#" "$SRC/deploy/outpost.service" >/etc/systemd/system/outpost.service
  # An agent from before step 9 ran from this folder; it now installs with the one-line command.
  if [ -f /etc/systemd/system/outpost-agent.service ] && grep -q "^ExecStart=.* $APP/apps/agent/" /etc/systemd/system/outpost-agent.service; then
    echo "Note: the agent on this machine ran from $APP; reinstall it with the one-line command on the admin page." >&2
    systemctl disable --now outpost-agent >/dev/null 2>&1 || true
  fi
  systemctl daemon-reload
  systemctl enable outpost >/dev/null 2>&1
  systemctl stop outpost 2>/dev/null || true
fi
rm -rf "$APP.old"
[ -d "$APP" ] && mv "$APP" "$APP.old"
mv "$APP.new" "$APP"

if has_systemd && configured; then
  say "Starting outpost"
  systemctl start outpost
  sleep 3
  if ! systemctl is-active --quiet outpost; then
    journalctl -u outpost -n 30 --no-pager || true
    if [ -d "$APP.old" ]; then
      echo "The new version did not start; putting the previous one back." >&2
      rm -rf "$APP.failed" && mv "$APP" "$APP.failed" && mv "$APP.old" "$APP"
      systemctl start outpost || true
    fi
    die "outpost did not start (see the log above)"
  fi
fi
if has_systemd && [ -n "$DOMAIN" ]; then
  systemctl enable caddy >/dev/null 2>&1 || true
  systemctl reload-or-restart caddy || echo "Caddy didn't start: check journalctl -u caddy (ports 80 and 443 must reach this machine)." >&2
fi
rm -rf "$APP.old"

say "Done"
echo "Code: $APP (read-only)   Data: $DATA   Audit log: $LOGS   Settings: $ENV_FILE"
echo "Agent bundles: $(sed -n 's/.*"version":"\([^"]*\)".*/\1/p' "$APP/dist-bundles/manifest.json" 2>/dev/null || echo none)"
if ! configured; then
  cat <<NEXT

Next:
  1. sudo outpost-admin hash-password        (copy the line it prints)
  2. sudo editor $ENV_FILE                    (AI_GATEWAY_KEY, OUTPOST_USERNAME, OUTPOST_PASSWORD_HASH${DOMAIN:+; the domain is filled in})
  3. sudo systemctl start outpost && systemctl status outpost
  4. Open ${DOMAIN:+https://$DOMAIN}${DOMAIN:-the site}, sign in, set up two-factor sign-in, then Admin -> Server -> Add a server.
NEXT
fi
if configured && ! grep -Eq '^AI_GATEWAY_KEY=.+' "$ENV_FILE"; then
  echo
  echo "Set AI_GATEWAY_KEY in $ENV_FILE, then: sudo systemctl restart outpost   (until then, no AI for any server)"
fi
if [ -n "$DOMAIN" ]; then
  echo
  echo "Firewall / security group: open 443 and 80 (the website, and HTTPS certificates) and $AGENT_PORT (agents)."
fi
