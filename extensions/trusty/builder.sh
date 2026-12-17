#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y --no-install-recommends \
  bison \
  build-essential \
  ca-certificates \
  curl \
  flex \
  fontconfig \
  git \
  git-core \
  gnupg \
  lib32ncurses-dev \
  lib32z1-dev \
  libc6-dev-i386 \
  libgl1-mesa-dev \
  libx11-dev \
  libxml2-utils \
  make \
  python-is-python3 \
  python3 \
  python3-pip \
  python3-yaml \
  rsync \
  unzip \
  x11proto-core-dev \
  xsltproc \
  zip \
  zlib1g-dev

install -d -m 0755 /usr/local/bin
curl -fsSL --retry 3 https://storage.googleapis.com/git-repo-downloads/repo -o /usr/local/bin/repo
chmod 0755 /usr/local/bin/repo

apt-get clean
rm -rf /var/lib/apt/lists/*
