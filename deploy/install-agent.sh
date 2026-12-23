#!/usr/bin/env bash
# Install, update or remove the Outpost agent on this server (Linux with systemd, or
# macOS; Windows has install-agent.ps1). Served by the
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
#   --workspace <folder>   the first working folder (default: /srv/outpost; macOS: /Users/Shared/outpost)
#   --replace              enrol again with --code, replacing this server's identity
#   --no-packages          don't install git, python3-venv and bubblewrap
#   --uninstall            stop and remove the agent (keeps its data; add --purge to delete it)
#
# Run the same command again to update: the settings, data and enrolment stay.
# The agent starts with the server and is started again if it ever stops (systemd; launchd on macOS).
# Everything is inside main(), so a download cut off halfway runs nothing.
set -euo pipefail
umask 022

GATEWAY="@GATEWAY@"
VERSION="@VERSION@"
FILE_X64="@FILE_X64@"
SHA_X64="@SHA_X64@"
FILE_ARM64="@FILE_ARM64@"
SHA_ARM64="@SHA_ARM64@"
FILE_MAC_X64="@FILE_MAC_X64@"
SHA_MAC_X64="@SHA_MAC_X64@"
FILE_MAC_ARM64="@FILE_MAC_ARM64@"
SHA_MAC_ARM64="@SHA_MAC_ARM64@"

APP=/opt/outpost/agent
ETC=/etc/outpost
ENV_FILE=$ETC/agent.env
DATA=/var/lib/outpost/agent
LOGS=/var/log/outpost/agent
UNIT=/etc/systemd/system/outpost-agent.service
HELPER=/usr/local/sbin/outpost-agent
TMP_DIR=""
OS=$(uname -s)
ROOT_GROUP=root
FIRST_WORKSPACE=/srv/outpost
if [ "$OS" = Darwin ]; then
  ROOT_GROUP=wheel
  FIRST_WORKSPACE=/Users/Shared/outpost
  UNIT=/Library/LaunchDaemons/online.outpost.agent.plist
fi
LABEL=online.outpost.agent

say() { printf '\n== %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }
die() { printf '\noutpost: %s\n' "$*" >&2; exit 1; }

# ---------- the service: systemd, or launchd on macOS ----------
svc_install() { # from the unit file in the bundle at $1
  if [ "$OS" = Darwin ]; then
    plist >"$UNIT.new" && chown root:wheel "$UNIT.new" && chmod 0644 "$UNIT.new" && mv "$UNIT.new" "$UNIT"
  else
    install -m 0644 "$1/outpost-agent.service" "$UNIT"
    systemctl daemon-reload
    systemctl enable outpost-agent >/dev/null 2>&1
  fi
}
svc_stop() {
  if [ "$OS" = Darwin ]; then
    launchctl bootout "system/$LABEL" 2>/dev/null || true
    # bootout returns before the program has ended.
    for _ in $(seq 1 30); do launchctl print "system/$LABEL" >/dev/null 2>&1 || break; sleep 1; done
  else systemctl stop outpost-agent 2>/dev/null || true; fi
}
svc_start() {
  if [ "$OS" = Darwin ]; then
    launchctl enable "system/$LABEL"
    launchctl bootstrap system "$UNIT"
  else systemctl start outpost-agent; fi
}
svc_running() {
  if [ "$OS" = Darwin ]; then launchctl print "system/$LABEL" 2>/dev/null | grep -q 'state = running'
  else systemctl is-active --quiet outpost-agent; fi
}
svc_log() { # since the start at $1
  if [ "$OS" = Darwin ]; then cat "$LOGS/agent.log" 2>/dev/null || true
  else journalctl -u outpost-agent --since "@$1" --no-pager 2>/dev/null || true; fi
}

plist() {
  cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array><string>$APP/node/bin/node</string><string>$APP/apps/agent/dist/main.js</string></array>
  <key>WorkingDirectory</key><string>$APP</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>NODE_ENV</key><string>production</string>
    <key>PATH</key><string>/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>HOME</key><string>/var/root</string>
    <key>OUTPOST_ENV_FILE</key><string>$ENV_FILE</string>
    <key>OUTPOST_AGENT_DB</key><string>$DATA/agent.db</string>
    <key>OUTPOST_SNAPSHOTS_DIR</key><string>$DATA/snapshots</string>
    <key>OUTPOST_AGENT_AUDIT_LOG</key><string>$LOGS/audit.jsonl</string>
    <key>OUTPOST_AGENT_IDENTITY_DIR</key><string>$DATA/identity</string>
    <key>OUTPOST_AGENT_ENROL_FILE</key><string>/var/lib/outpost/agent-enrol</string>
    <key>OUTPOST_LOG_FILE</key><string>$LOGS/agent.log</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>ExitTimeOut</key><integer>20</integer>
  <key>Umask</key><integer>18</integer>
</dict>
</plist>
PLIST
}

# sed -i differs between Linux and macOS, so edit through a second file.
edit_env() {
  sed "$@" "$ENV_FILE" >"$ENV_FILE.new"
  chmod 0600 "$ENV_FILE.new"
  mv "$ENV_FILE.new" "$ENV_FILE"
}

helper_script() {
  local status="exec systemctl status outpost-agent --no-pager" logs="exec journalctl -u outpost-agent -n 100 --no-pager" restart="exec systemctl restart outpost-agent"
  if [ "$OS" = Darwin ]; then
    status="exec launchctl print system/$LABEL"
    logs="exec tail -n 100 $LOGS/agent.log"
    restart="exec launchctl kickstart -k system/$LABEL"
  fi
  cat <<HELPER
#!/bin/sh
# outpost-agent passkey-code <user>   a one-time code for that user to add a passkey for approvals
# outpost-agent passkeys [remove <id>] the passkeys this agent trusts
# outpost-agent enrol <code> [--replace]
# outpost-agent status | logs | restart
case "\$1" in
  status) $status ;;
  logs) $logs ;;
  restart) $restart ;;
  passkey-code | passkeys | enrol) ;;
  *) echo "usage: outpost-agent passkey-code <user> | passkeys [remove <id>] | enrol <code> [--replace] | status | logs | restart" >&2; exit 1 ;;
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
  svc_stop
  [ "$OS" = Darwin ] || systemctl disable outpost-agent >/dev/null 2>&1 || true
  rm -f "$UNIT" "$HELPER"
  rm -rf /etc/systemd/system/outpost-agent.service.d
  [ "$OS" = Darwin ] || systemctl daemon-reload || true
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
  case "$OS" in
    Linux) [ -d /run/systemd/system ] || die "on Linux the agent needs systemd, which starts it with the server" ;;
    Darwin) ;;
    *) die "this script is for Linux and macOS; on Windows use the PowerShell command from the admin page" ;;
  esac
  if [ "$remove" = 1 ]; then uninstall "$purge"; return; fi
  if [ -n "$passkey_user" ] && ! [[ "$passkey_user" =~ ^[A-Za-z0-9._-]{2,40}$ ]]; then die "--passkey-user: not a username"; fi

  local file sha
  case "$OS $(uname -m)" in
    Linux\ x86_64 | Linux\ amd64) file=$FILE_X64; sha=$SHA_X64 ;;
    Linux\ aarch64 | Linux\ arm64) file=$FILE_ARM64; sha=$SHA_ARM64 ;;
    Darwin\ x86_64) file=$FILE_MAC_X64; sha=$SHA_MAC_X64 ;;
    Darwin\ arm64) file=$FILE_MAC_ARM64; sha=$SHA_MAC_ARM64 ;;
    *) die "no agent bundle for this CPU ($(uname -m)); x86_64 and aarch64 are supported" ;;
  esac
  [ -n "$file" ] && [ -n "$sha" ] || die "the gateway has no agent bundle for $OS $(uname -m) yet (an admin builds them with deploy/build-agent-bundles.sh)"
  local first=1
  [ -f "$DATA/identity/identity.json" ] && first=0
  if [ "$first" = 1 ] && [ -z "$code" ]; then die "a new server needs --code <one-time code> from the admin page (Server card)"; fi

  say "Outpost agent $VERSION from $GATEWAY"

  # ---------- system packages ----------
  if [ "$OS" = Darwin ]; then
    # git comes with Apple's command line tools; without them /usr/bin/git only opens a dialog.
    xcode-select -p >/dev/null 2>&1 || note "No git here, so changes can't be undone. To turn undo on: xcode-select --install, then run this again."
  elif [ "$packages" = 1 ]; then
    say "System packages: git (undo), python3-venv (the Git tools), bubblewrap (the command sandbox)"
    if command -v apt-get >/dev/null; then
      DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git python3 python3-venv bubblewrap ca-certificates curl >/dev/null
    elif command -v dnf >/dev/null; then
      dnf install -y -q git python3 bubblewrap ca-certificates curl >/dev/null
    elif command -v yum >/dev/null; then
      yum install -y -q git python3 bubblewrap ca-certificates curl >/dev/null
    elif command -v zypper >/dev/null; then
      zypper --non-interactive --quiet install git python3 bubblewrap ca-certificates curl tar gzip >/dev/null
    elif command -v pacman >/dev/null; then
      pacman -S --noconfirm --needed git python bubblewrap ca-certificates curl tar gzip >/dev/null
    else
      note "No known package manager here: install git, python3 with venv and bubblewrap yourself."
    fi
  fi
  local sum=(sha256sum)
  [ "$OS" = Darwin ] && sum=(shasum -a 256)
  for tool in curl tar gzip "${sum[0]}"; do command -v "$tool" >/dev/null || die "$tool is needed"; done

  # ---------- download and check ----------
  say "Downloading $file"
  TMP_DIR=$(mktemp -d)
  trap 'rm -rf "${TMP_DIR:-}"' EXIT
  local tmp=$TMP_DIR
  local secure=()
  case "$GATEWAY" in https://*) secure=(--proto '=https' --tlsv1.2) ;; esac
  curl -fsSL ${secure[@]+"${secure[@]}"} "$GATEWAY/agent-bundles/$file" -o "$tmp/bundle.tar.gz" || die "download failed"
  echo "$sha  $tmp/bundle.tar.gz" | "${sum[@]}" -c - >/dev/null 2>&1 || die "the download doesn't match its SHA-256; nothing was changed"
  note "SHA-256 checked: $sha"

  rm -rf "$APP.new"
  install -d -m 0755 /opt/outpost "$APP.new"
  tar -xzf "$tmp/bundle.tar.gz" -C "$APP.new" --no-same-owner
  chown -R "root:$ROOT_GROUP" "$APP.new"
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
#   sudo outpost-agent restart
# No AI key here: the Outpost gateway at $GATEWAY holds it and calls the AI for this agent.

# What the agent may reach (comma-separated). Default: the whole system, narrowed by permissions.
OUTPOST_SCOPE=${scope:-/}
# The first working folder, offered to the gateway when it has no workspaces yet.
OUTPOST_ALLOWED_ROOT=${workspace:-$FIRST_WORKSPACE}
# Approving a change: off = a click in the browser; required = signed with your passkey too
# (add one with: sudo outpost-agent passkey-code <user>, then Account -> Passkeys for approvals).
OUTPOST_SIGNED_APPROVALS=off
# Where passkey signatures for approvals may come from: the gateway's own address.
OUTPOST_APPROVAL_ORIGINS=$GATEWAY
# Secrets the agent may read after all (full paths, comma-separated). It never reads them by default.
OUTPOST_SECRETS_ALLOW=
ENV
  elif [ -n "$scope" ]; then
    edit_env "s#^OUTPOST_SCOPE=.*#OUTPOST_SCOPE=$scope#"
  fi
  # Approvals: a click unless --passkey-user asks for passkeys. Older installs have no line: the default (off) applies.
  if [ -n "$passkey_user" ]; then
    if grep -q '^OUTPOST_SIGNED_APPROVALS=' "$ENV_FILE"; then
      edit_env 's/^OUTPOST_SIGNED_APPROVALS=.*/OUTPOST_SIGNED_APPROVALS=required/'
    else
      printf '\n# Approving a change needs your passkey (off = a click in the browser).\nOUTPOST_SIGNED_APPROVALS=required\n' >>"$ENV_FILE"
    fi
  fi
  # An older install kept the AI key here. The gateway holds it now: take it off this server.
  if grep -q '^AI_GATEWAY_KEY=' "$ENV_FILE"; then
    edit_env -e '/^# Your air_ key for the AI gateway\./d' -e '/^AI_GATEWAY_KEY=/d'
    note "Removed the AI key from $ENV_FILE: the Outpost gateway holds it now."
  fi
  chown "root:$ROOT_GROUP" "$ENV_FILE"
  chmod 0600 "$ENV_FILE"
  local root
  root=$(sed -n 's/^OUTPOST_ALLOWED_ROOT=//p' "$ENV_FILE" | head -n1)
  [ -n "$root" ] && install -d -m 0755 "$root"

  # ---------- swap in the new version ----------
  say "Installing to $APP"
  install -d -m 0755 "$(dirname "$HELPER")"
  svc_install "$APP.new"
  helper_script >"$HELPER.new" && chmod 0755 "$HELPER.new" && mv "$HELPER.new" "$HELPER"
  svc_stop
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
      if ! "$HELPER" "${args[@]}"; then
        # A server that was already enrolled keeps its identity: leave it running.
        [ "$first" = 1 ] || svc_start || true
        die "enrolment failed (see above). Get a new code on the admin page and run the command again."
      fi
    fi
  fi

  # ---------- start, or put the previous version back ----------
  say "Starting"
  local since
  since=$(date +%s)
  [ "$OS" = Darwin ] && rm -f "$LOGS/agent.log"
  svc_start
  local connected=0
  for _ in $(seq 1 30); do
    if grep -q "Connected to the gateway" <<<"$(svc_log "$since")"; then connected=1; break; fi
    sleep 1
    svc_running || break
  done
  if ! svc_running; then
    svc_log "$since" | tail -n 30
    svc_stop
    if [ -d "$APP.old" ]; then
      echo "The new version did not start; putting the previous one back." >&2
      rm -rf "$APP.failed" && mv "$APP" "$APP.failed" && mv "$APP.old" "$APP"
      svc_install "$APP"
      svc_start || true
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
  note "It starts with the server and is started again if it stops: nothing to maintain."
  note "Helper: sudo outpost-agent status | logs | restart | passkey-code <user> | passkeys"
  note "Update: run the same command again. Remove: the same with --uninstall instead of --code ..."
}

main "$@"
