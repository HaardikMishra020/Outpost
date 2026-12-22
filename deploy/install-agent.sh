#!/usr/bin/env bash
# Install, update or remove the Outpost agent on this server. Served by the
# Outpost gateway at @GATEWAY@, which fills in its address and the SHA-256 of
# each bundle. Copy the command from the admin page (Server card):
#
#   sudo bash -c "$(curl -fsSL @GATEWAY@/install-agent.sh)" install-agent --code <one-time code>
#
# Or download it, read it, then run it:
#
#   curl -fsSL @GATEWAY@/install-agent.sh -o install-agent.sh
#   less install-agent.sh
#   sudo bash install-agent.sh --code <one-time code>
#
# Options:
#   --code <code>          enrol with this one-time code from the admin page (first install,
#                          or with --replace after the server was revoked)
#   --passkey-user <name>  require a passkey for approvals on this server, and print a one-time code
#                          for that Outpost user to add one (default: approving is a click in the browser)
#   --scope <paths>        what the agent may reach (comma-separated; default: the whole system, /)
#   --workspace <folder>   the first working folder (default: /srv/outpost)
#   --replace              enrol again with --code, replacing this server's identity
#   --no-packages          don't install git, python3-venv and bubblewrap
#   --uninstall            stop and remove the agent (keeps its data; add --purge to delete it)
#
# Run the same command again to update: the settings, data and enrolment stay.
# Everything is inside main(), so a download cut off halfway runs nothing.
set -euo pipefail
umask 022

GATEWAY="@GATEWAY@"
VERSION="@VERSION@"
FILE_X64="@FILE_X64@"
SHA_X64="@SHA_X64@"
FILE_ARM64="@FILE_ARM64@"
SHA_ARM64="@SHA_ARM64@"

APP=/opt/outpost/agent
ETC=/etc/outpost
ENV_FILE=$ETC/agent.env
DATA=/var/lib/outpost/agent
LOGS=/var/log/outpost/agent
UNIT=/etc/systemd/system/outpost-agent.service
HELPER=/usr/local/sbin/outpost-agent
TMP_DIR=""

say() { printf '\n== %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }
die() { printf '\noutpost: %s\n' "$*" >&2; exit 1; }

helper_script() {
  cat <<HELPER
#!/bin/sh
# outpost-agent passkey-code <user>   a one-time code for that user to add a passkey for approvals
# outpost-agent passkeys [remove <id>] the passkeys this agent trusts
# outpost-agent enrol <code> [--replace]
# outpost-agent status | logs
case "\$1" in
  status) exec systemctl status outpost-agent --no-pager ;;
  logs) exec journalctl -u outpost-agent -n 100 --no-pager ;;
  passkey-code | passkeys | enrol) ;;
  *) echo "usage: outpost-agent passkey-code <user> | passkeys [remove <id>] | enrol <code> [--replace] | status | logs" >&2; exit 1 ;;
esac
[ "\$(id -u)" = 0 ] || { echo "run as root (sudo outpost-agent ...)" >&2; exit 1; }
exec env OUTPOST_CLI=outpost-agent OUTPOST_ENV_FILE=$ENV_FILE OUTPOST_AGENT_DB=$DATA/agent.db OUTPOST_SNAPSHOTS_DIR=$DATA/snapshots \\
  OUTPOST_AGENT_AUDIT_LOG=$LOGS/audit.jsonl OUTPOST_AGENT_IDENTITY_DIR=$DATA/identity \\
  OUTPOST_AGENT_ENROL_FILE=/var/lib/outpost/agent-enrol \\
  $APP/node/bin/node $APP/apps/agent/dist/main.js "\$@"
HELPER
}

uninstall() {
  local purge=$1
  say "Removing the Outpost agent"
  systemctl disable --now outpost-agent >/dev/null 2>&1 || true
  rm -f "$UNIT" "$HELPER"
  rm -rf /etc/systemd/system/outpost-agent.service.d
  systemctl daemon-reload || true
  rm -rf "$APP" "$APP.new" "$APP.old"
  if [ "$purge" = 1 ]; then
    rm -rf "$DATA" "$LOGS" "$ENV_FILE"
    note "Removed its data, logs and settings too."
  else
    note "Kept its data ($DATA), audit log ($LOGS) and settings ($ENV_FILE). Add --purge to delete them."
  fi
  note "Revoke this server on the admin page too, if it isn't coming back."
}

main() {
  local code="" passkey_user="" scope="" workspace="" replace=0 packages=1 remove=0 purge=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --code) code=${2:-}; shift 2 ;;
      --passkey-user) passkey_user=${2:-}; shift 2 ;;
      --scope) scope=${2:-}; shift 2 ;;
      --workspace) workspace=${2:-}; shift 2 ;;
      # Older commands: the AI key now lives on the Outpost gateway, so there is nothing to read.
      --key-file) shift 2; note "--key-file is no longer needed: the Outpost gateway holds the AI key." ;;
      --replace) replace=1; shift ;;
      --no-packages) packages=0; shift ;;
      --uninstall) remove=1; shift ;;
      --purge) purge=1; shift ;;
      *) die "unknown option $1 (see the top of this script)" ;;
    esac
  done

  # ---------- checks ----------
  [ "$(id -u)" = 0 ] || die "run it as root: sudo bash -c \"\$(curl -fsSL $GATEWAY/install-agent.sh)\" install-agent ..."
  [ "$(uname -s)" = Linux ] || die "the agent runs on Linux"
  [ -d /run/systemd/system ] || die "the agent needs systemd"
  if [ "$remove" = 1 ]; then uninstall "$purge"; return; fi
  if [ -n "$passkey_user" ] && ! [[ "$passkey_user" =~ ^[A-Za-z0-9._-]{2,40}$ ]]; then die "--passkey-user: not a username"; fi

  local file sha
  case "$(uname -m)" in
    x86_64 | amd64) file=$FILE_X64; sha=$SHA_X64 ;;
    aarch64 | arm64) file=$FILE_ARM64; sha=$SHA_ARM64 ;;
    *) die "no agent bundle for this CPU ($(uname -m)); x86_64 and aarch64 are supported" ;;
  esac
  [ -n "$file" ] && [ -n "$sha" ] || die "the gateway has no agent bundle for $(uname -m) yet (an admin builds them with deploy/build-agent-bundles.sh)"
  local first=1
  [ -f "$DATA/identity/identity.json" ] && first=0
  if [ "$first" = 1 ] && [ -z "$code" ]; then die "a new server needs --code <one-time code> from the admin page (Server card)"; fi

  say "Outpost agent $VERSION from $GATEWAY"

  # ---------- system packages ----------
  if [ "$packages" = 1 ]; then
    say "System packages: git (undo), python3-venv (the Git tools), bubblewrap (the command sandbox)"
    if command -v apt-get >/dev/null; then
      DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git python3 python3-venv bubblewrap ca-certificates curl >/dev/null
    elif command -v dnf >/dev/null; then
      dnf install -y -q git python3 bubblewrap ca-certificates curl >/dev/null
    else
      note "No apt-get or dnf here: install git, python3 with venv and bubblewrap yourself."
    fi
  fi
  for tool in curl tar gzip sha256sum; do command -v "$tool" >/dev/null || die "$tool is needed"; done

  # ---------- download and check ----------
  say "Downloading $file"
  TMP_DIR=$(mktemp -d)
  trap 'rm -rf "${TMP_DIR:-}"' EXIT
  local tmp=$TMP_DIR
  local secure=()
  case "$GATEWAY" in https://*) secure=(--proto '=https' --tlsv1.2) ;; esac
  curl -fsSL "${secure[@]}" "$GATEWAY/agent-bundles/$file" -o "$tmp/bundle.tar.gz" || die "download failed"
  echo "$sha  $tmp/bundle.tar.gz" | sha256sum -c --quiet - || die "the download doesn't match its SHA-256; nothing was changed"
  note "SHA-256 checked: $sha"

  rm -rf "$APP.new"
  install -d -m 0755 /opt/outpost "$APP.new"
  tar -xzf "$tmp/bundle.tar.gz" -C "$APP.new" --no-same-owner
  chown -R root:root "$APP.new"
  "$APP.new/node/bin/node" -e 'process.exit(0)' || die "the bundled Node.js doesn't run on this system"

  # The Git tools (read only), from wheels only so no package code runs while installing. Optional.
  if command -v python3 >/dev/null && python3 -c 'import sys, venv, ensurepip; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
    if python3 -m venv "$APP.new/mcp/git/.venv" >/dev/null 2>&1 &&
      "$APP.new/mcp/git/.venv/bin/python" -m pip install --quiet --disable-pip-version-check --no-cache-dir \
        --only-binary=:all: -r "$APP.new/mcp/git/requirements.lock" >/dev/null 2>&1; then
      note "Git tools installed."
    else
      rm -rf "$APP.new/mcp/git/.venv"
      note "The Git tools didn't install (no network to PyPI?); the agent works without them."
    fi
  else
    note "No Python 3.10+ with venv: the Git tools are left out."
  fi

  # ---------- settings (first time), folders ----------
  install -d -m 0755 "$ETC"
  install -d -m 0700 "$DATA" "$LOGS"
  if [ ! -f "$ENV_FILE" ]; then
    say "Settings: $ENV_FILE"
    cat >"$ENV_FILE" <<ENV
# Outpost agent settings (root only). Restart after changing:
#   systemctl restart outpost-agent
# No AI key here: the Outpost gateway at $GATEWAY holds it and calls the AI for this agent.

# What the agent may reach (comma-separated). Default: the whole system, narrowed by permissions.
OUTPOST_SCOPE=${scope:-/}
# The first working folder, offered to the gateway when it has no workspaces yet.
OUTPOST_ALLOWED_ROOT=${workspace:-/srv/outpost}
# Approving a change: off = a click in the browser; required = signed with your passkey too
# (add one with: sudo outpost-agent passkey-code <user>, then Account -> Passkeys for approvals).
OUTPOST_SIGNED_APPROVALS=off
# Where passkey signatures for approvals may come from: the gateway's own address.
OUTPOST_APPROVAL_ORIGINS=$GATEWAY
# Secrets the agent may read after all (full paths, comma-separated). It never reads them by default.
OUTPOST_SECRETS_ALLOW=
ENV
  elif [ -n "$scope" ]; then
    sed -i "s#^OUTPOST_SCOPE=.*#OUTPOST_SCOPE=$scope#" "$ENV_FILE"
  fi
  # Approvals: a click unless --passkey-user asks for passkeys. Older installs have no line: the default (off) applies.
  if [ -n "$passkey_user" ]; then
    if grep -q '^OUTPOST_SIGNED_APPROVALS=' "$ENV_FILE"; then
      sed -i 's/^OUTPOST_SIGNED_APPROVALS=.*/OUTPOST_SIGNED_APPROVALS=required/' "$ENV_FILE"
    else
      printf '\n# Approving a change needs your passkey (off = a click in the browser).\nOUTPOST_SIGNED_APPROVALS=required\n' >>"$ENV_FILE"
    fi
  fi
  # An older install kept the AI key here. The gateway holds it now: take it off this server.
  if grep -q '^AI_GATEWAY_KEY=' "$ENV_FILE"; then
    sed -i -e '/^# Your air_ key for the AI gateway\./d' -e '/^AI_GATEWAY_KEY=/d' "$ENV_FILE"
    note "Removed the AI key from $ENV_FILE: the Outpost gateway holds it now."
  fi
  chown root:root "$ENV_FILE"
  chmod 0600 "$ENV_FILE"
  local root
  root=$(sed -n 's/^OUTPOST_ALLOWED_ROOT=//p' "$ENV_FILE" | head -n1)
  [ -n "$root" ] && install -d -m 0755 "$root"

  # ---------- swap in the new version ----------
  say "Installing to $APP"
  install -m 0644 "$APP.new/outpost-agent.service" "$UNIT"
  helper_script >"$HELPER.new" && chmod 0755 "$HELPER.new" && mv "$HELPER.new" "$HELPER"
  systemctl daemon-reload
  systemctl enable outpost-agent >/dev/null 2>&1
  systemctl stop outpost-agent 2>/dev/null || true
  rm -rf "$APP.old"
  [ -d "$APP" ] && mv "$APP" "$APP.old"
  mv "$APP.new" "$APP"

  # ---------- enrolment ----------
  if [ -n "$code" ]; then
    if [ "$first" = 0 ] && [ "$replace" = 0 ]; then
      note "Already enrolled; the code was not used. (To enrol again, e.g. after it was revoked: add --replace.)"
    else
      say "Enrolling with the gateway"
      local args=(enrol "$code")
      [ "$replace" = 1 ] && args+=(--replace)
      "$HELPER" "${args[@]}" || die "enrolment failed (see above). Get a new code on the admin page and run the command again."
    fi
  fi

  # ---------- start, or put the previous version back ----------
  say "Starting"
  local since
  since=$(date +%s)
  systemctl start outpost-agent
  local connected=0
  for _ in $(seq 1 30); do
    if grep -q "Connected to the gateway" <<<"$(journalctl -u outpost-agent --since "@$since" --no-pager 2>/dev/null)"; then connected=1; break; fi
    systemctl is-active --quiet outpost-agent || break
    sleep 1
  done
  if ! systemctl is-active --quiet outpost-agent; then
    journalctl -u outpost-agent --since "@$since" -n 30 --no-pager || true
    if [ -d "$APP.old" ]; then
      echo "The new version did not start; putting the previous one back." >&2
      rm -rf "$APP.failed" && mv "$APP" "$APP.failed" && mv "$APP.old" "$APP"
      install -m 0644 "$APP/outpost-agent.service" "$UNIT" && systemctl daemon-reload
      systemctl start outpost-agent || true
    fi
    die "the agent did not start (see the log above)"
  fi
  rm -rf "$APP.old"
  if [ "$connected" = 1 ]; then note "Running, and connected to the gateway."; else note "Running, but not connected to the gateway yet: check with: sudo outpost-agent logs"; fi

  if [ -n "$passkey_user" ]; then
    say "Passkey for approvals (required on this server)"
    "$HELPER" passkey-code "$passkey_user" || note "Couldn't make a passkey code; later: sudo outpost-agent passkey-code $passkey_user"
    note "Type it on the Account page (Passkeys for approvals) while signed in as $passkey_user."
  fi

  say "Done: Outpost agent $VERSION"
  note "Settings: $ENV_FILE   Data: $DATA   Audit log: $LOGS/audit.jsonl"
  if grep -q '^OUTPOST_SIGNED_APPROVALS=required' "$ENV_FILE"; then
    note "Approvals: signed with your passkey (OUTPOST_SIGNED_APPROVALS=required in the settings)."
  else
    note "Approvals: a click in the browser. To require your passkey: the same command with --passkey-user <you>."
  fi
  note "Helper: sudo outpost-agent status | logs | passkey-code <user> | passkeys"
  note "Update: run the same command again. Remove: the same with --uninstall instead of --code ..."
}

main "$@"
