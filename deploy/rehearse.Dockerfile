# A stand-in for a fresh Ubuntu 24.04 VPS, with systemd running, to rehearse deploy/install.sh.
#   docker build -f deploy/rehearse.Dockerfile -t outpost-rehearse .
#   docker run -d --name outpost-rehearse --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw outpost-rehearse
#   docker exec -it outpost-rehearse bash -c "cd /root/outpost && ./deploy/install.sh"
# For the one-line agent install, run two of them on one network (e.g. "gw" and "srv"): install.sh on
# gw, make the command on its admin page, then run it on srv. Passkeys need https except on localhost,
# so have srv reach gw's website as localhost:3000 (e.g. socat) or give gw a real https address.
FROM ubuntu:24.04
ARG NODE_VERSION=26.13.1
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv dbus ca-certificates curl xz-utils zip unzip libatomic1 git python3 python3-venv bubblewrap util-linux \
 && rm -rf /var/lib/apt/lists/*
# Node.js from nodejs.org, checked against the published checksum.
RUN cd /tmp \
 && curl -fsSLO "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" \
 && curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt" | grep " node-v${NODE_VERSION}-linux-x64.tar.xz\$" | sha256sum -c - \
 && tar -xJf "node-v${NODE_VERSION}-linux-x64.tar.xz" -C /usr/local --strip-components=1 \
 && rm "node-v${NODE_VERSION}-linux-x64.tar.xz"
COPY . /root/outpost
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
