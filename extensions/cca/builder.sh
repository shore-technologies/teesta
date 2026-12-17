#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

dpkg --add-architecture arm64
apt-get update
apt-get install -y --no-install-recommends \
  acpica-tools \
  bc \
  bison \
  build-essential \
  ca-certificates \
  cmake \
  cpio \
  device-tree-compiler \
  docker.io \
  dosfstools \
  file \
  flex \
  g++ \
  g++-aarch64-linux-gnu \
  gcc-aarch64-linux-gnu \
  git \
  kmod \
  libc6-dev-arm64-cross \
  libssl-dev \
  ninja-build \
  pkg-config \
  python-is-python3 \
  python3 \
  python3-jinja2 \
  python3-pyelftools \
  python3-setuptools \
  rsync \
  uuid-dev \
  xz-utils

# The realm and host userland: a static arm64 busybox.
install -d -m 0755 /opt/tee/arm64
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
