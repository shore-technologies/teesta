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
  dosfstools \
  gdisk \
  gzip \
  linux-image-virtual \
  mtools \
  ovmf \
  python3 \
  python3-pefile \
  qemu-utils \
  systemd-boot-efi \
  systemd-ukify \
  zstd

# The TEE guest drivers and the storage drivers of the cloud providers are
# modules of the distribution kernel; part of them ship in its extra-modules
# package. The guest image takes them from here, for the kernel that
# linux-image-virtual installed.
kernel_version="$(find /boot -maxdepth 1 -name 'vmlinuz-*' | LC_ALL=C sort -V | tail -n 1)"
kernel_version="${kernel_version#/boot/vmlinuz-}"
[[ -n "$kernel_version" ]] || { echo "no kernel image was installed" >&2; exit 1; }
apt-get install -y --no-install-recommends "linux-modules-extra-${kernel_version}"
for module in tsm sev-guest tdx-guest nvme hv_storvsc; do
  find "/lib/modules/${kernel_version}" -name "${module}.ko*" | grep -q . ||
    { echo "kernel module ${module} is missing for ${kernel_version}" >&2; exit 1; }
done
[[ -x /usr/lib/systemd/systemd-measure ]] || { echo "systemd-measure is missing" >&2; exit 1; }

# nitro-tpm-pcr-compute is AWS's tool for the reference values of EC2 instance
# attestation; without it those values are reported as not-computed.
NITRO_TPM_TOOLS_REPO="${NITRO_TPM_TOOLS_REPO:-https://github.com/aws/NitroTPM-Tools}"
NITRO_TPM_TOOLS_REV="${NITRO_TPM_TOOLS_REV:-cfb39eb2ff47e493f278e54768986ba79c5b2421}"
if [[ "${FEATURE_NITRO_TPM_PCR_COMPUTE:-true}" == "true" ]]; then
  apt-get install -y --no-install-recommends build-essential cmake git
  export RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo
  curl -fsSL --retry 3 https://sh.rustup.rs | sh -s -- -y --profile minimal --no-modify-path
  /opt/cargo/bin/cargo install --locked --root /usr/local \
    --git "$NITRO_TPM_TOOLS_REPO" --rev "$NITRO_TPM_TOOLS_REV" nitro-tpm-pcr-compute
  rm -rf /opt/rustup /opt/cargo
  nitro-tpm-pcr-compute --version
fi

apt-get clean
rm -rf /var/lib/apt/lists/*
