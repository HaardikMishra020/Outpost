# Linux check (plan step 5): build Outpost and run every test on Linux, as a
# non-root user, exactly as on a server. Nothing secret goes in (.dockerignore).
#   docker build -f deploy/linux-check.Dockerfile -t outpost-linux-check .
#   docker run --rm --security-opt seccomp=unconfined --security-opt apparmor=unconfined outpost-linux-check
# (Docker's default profiles stop the user namespaces bubblewrap makes for the
# command sandbox; a real server needs no such flags.)
FROM node:26-trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends git python3 python3-venv ca-certificates bubblewrap util-linux curl xz-utils zip unzip \
 && rm -rf /var/lib/apt/lists/*

# Node 25+ no longer ships corepack: install the pnpm version package.json pins.
RUN npm install -g --no-fund --no-audit pnpm@11.29.0
RUN useradd --create-home --shell /usr/sbin/nologin outpost
USER outpost
WORKDIR /home/outpost/app

COPY --chown=outpost:outpost . .
RUN pnpm install --frozen-lockfile
# The Git MCP server, pinned from the lock file.
RUN python3 -m venv mcp/git/.venv && mcp/git/.venv/bin/python -m pip install --no-cache-dir --disable-pip-version-check -q -r mcp/git/requirements.lock

CMD ["pnpm", "test"]
