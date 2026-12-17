#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y --no-install-recommends \
  busybox-static \
  ca-certificates \
  cpio \
  curl \
  docker.io \
  gzip \
  linux-image-virtual \
  ovmf \
  python3 \
  python3-pefile \
  systemd-boot-efi \
  systemd-ukify \
  zstd

# The TDX guest driver and the TSM report interface are modules of the
# distribution kernel and ship in its extra-modules package. The guest image
# takes them from here, for the kernel that linux-image-virtual installed.
kernel_version="$(find /boot -maxdepth 1 -name 'vmlinuz-*' | LC_ALL=C sort -V | tail -n 1)"
kernel_version="${kernel_version#/boot/vmlinuz-}"
[[ -n "$kernel_version" ]] || { echo "no kernel image was installed" >&2; exit 1; }
apt-get install -y --no-install-recommends "linux-modules-extra-${kernel_version}"
for module in tsm tdx-guest; do
  find "/lib/modules/${kernel_version}" -name "${module}.ko*" | grep -q . ||
    { echo "kernel module ${module} is missing for ${kernel_version}" >&2; exit 1; }
done

# tdx-measure replays the RTMR1/RTMR2 event log; without it those registers
# are reported as not-computed.
TDX_MEASURE_REPO="${TDX_MEASURE_REPO:-https://github.com/virtee/tdx-measure}"
TDX_MEASURE_REV="${TDX_MEASURE_REV:-08fc6201b576e8f19a16252125f416d8203a93a3}"
if [[ "${FEATURE_TDX_MEASURE:-true}" == "true" ]]; then
  apt-get install -y --no-install-recommends build-essential git
  export RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo
  curl -fsSL --retry 3 https://sh.rustup.rs | sh -s -- -y --profile minimal --no-modify-path
  /opt/cargo/bin/cargo install --locked --root /usr/local \
    --git "$TDX_MEASURE_REPO" --rev "$TDX_MEASURE_REV" tdx-measure-cli
  rm -rf /opt/rustup /opt/cargo
  tdx-measure --version
fi

apt-get clean
rm -rf /var/lib/apt/lists/*
