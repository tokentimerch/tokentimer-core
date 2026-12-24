#!/bin/bash
# Prepares the machine: Docker, Go, nginx, the distribution's Certbot, Node.js 24 and pnpm.
set -euo pipefail
. /etc/os-release
case "$ID" in
  almalinux)
    # A mirror can be out of date for a few minutes.
    dnf() { for _ in 1 2 3 4 5; do command dnf "$@" && return; command dnf -q clean metadata; sleep 30; done; return 1; }
    dnf -yq install dnf-plugins-core epel-release
    dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
    dnf -yq install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin \
      nginx certbot golang git tar xz audit policycoreutils python3-pip ;;
  ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q >/dev/null
    apt-get install -yq docker.io docker-compose-v2 docker-buildx nginx certbot python3-venv golang-go git xz-utils >/dev/null ;;
esac
systemctl enable --now docker
systemctl disable --now nginx

cd /tmp
version=v24.24.0
curl -fsSLO "https://nodejs.org/dist/$version/node-$version-linux-x64.tar.xz"
curl -fsSL "https://nodejs.org/dist/$version/SHASUMS256.txt" | grep "node-$version-linux-x64.tar.xz" | sha256sum --check
tar -xJf "node-$version-linux-x64.tar.xz" -C /usr/local --strip-components=1 --no-same-owner
if command -v restorecon >/dev/null; then restorecon -R /usr/local; fi
npm install --global --silent pnpm@11.28.8

# The same Certbot version as the pull request check.
python3 -m venv /opt/certbot
/opt/certbot/bin/pip install --quiet certbot==4.2.0
echo "node $(node --version), $(go version), $(docker --version), $(certbot --version 2>&1), $(nginx -v 2>&1)"
