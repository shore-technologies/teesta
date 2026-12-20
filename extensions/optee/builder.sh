#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y --no-install-recommends \
  acpica-tools \
  bc \
  bison \
  build-essential \
  ca-certificates \
  cpio \
  device-tree-compiler \
  file \
  flex \
  g++ \
  g++-aarch64-linux-gnu \
  gcc-aarch64-linux-gnu \
  git \
  kmod \
  libc6-dev-arm64-cross \
  libssl-dev \
  openssl \
  pkg-config \
  python-is-python3 \
  python3 \
  python3-cryptography \
  python3-pyelftools \
  python3-setuptools \
  rsync \
  uuid-dev \
  xz-utils

# The normal-world userland: a static arm64 busybox. Ubuntu serves arm64
# packages from its ports archive, so the archive of the image is limited to
# its own architecture and the ports archive is added for arm64.
install -d -m 0755 /opt/tee/arm64
dpkg --add-architecture arm64
sed -i '/^Types:/a Architectures: amd64' /etc/apt/sources.list.d/ubuntu.sources
# shellcheck disable=SC1091 # the release file of the base image
codename="$(. /etc/os-release && printf '%s' "$VERSION_CODENAME")"
cat > /etc/apt/sources.list.d/ubuntu-ports.sources <<SOURCES
Types: deb
URIs: http://ports.ubuntu.com/ubuntu-ports
Suites: ${codename} ${codename}-updates ${codename}-security
Components: main
Architectures: arm64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
SOURCES
apt-get update
(
  cd /tmp
  apt-get download busybox-static:arm64
  dpkg-deb -x busybox-static_*_arm64.deb /opt/tee/arm64
  rm -f -- busybox-static_*_arm64.deb
)
[[ -e /opt/tee/arm64/bin/busybox ]] || {
  mkdir -p /opt/tee/arm64/bin
  ln -s ../usr/bin/busybox /opt/tee/arm64/bin/busybox
}
test -x /opt/tee/arm64/bin/busybox

apt-get clean
rm -rf /var/lib/apt/lists/*
