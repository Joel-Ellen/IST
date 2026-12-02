#!/usr/bin/env bash
# Run as root only inside the dedicated Ubuntu lab distro.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo 'Run as root in the lab distro'; exit 1; }
. /etc/os-release
[ "$ID" = ubuntu ] || { echo 'Ubuntu required'; exit 1; }
if dpkg-query -W docker.io podman-docker containerd runc 2>/dev/null | grep -q .; then
  echo 'Existing container packages detected; review conflicts before continuing'; exit 1
fi
apt-get update
apt-get install -y ca-certificates curl
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: ${UBUNTU_CODENAME:-$VERSION_CODENAME}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
service docker start
docker version
docker compose version
# Persist the exact versions installed for reproducibility.
dpkg-query -W docker-ce docker-ce-cli containerd.io docker-compose-plugin
