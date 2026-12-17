#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y --no-install-recommends \
  busybox-static \
  ca-certificates \
  cpio \
  docker.io \
  gzip \
  linux-image-virtual \
  ovmf \
  python3 \
  python3-pefile \
  python3-pip \
  systemd-boot-efi \
  systemd-ukify \
  zstd

# The SEV-SNP guest driver and the TSM report interface are modules of the
# distribution kernel and ship in its extra-modules package. The guest image
# takes them from here, for the kernel that linux-image-virtual installed.
kernel_version="$(find /boot -maxdepth 1 -name 'vmlinuz-*' | LC_ALL=C sort -V | tail -n 1)"
kernel_version="${kernel_version#/boot/vmlinuz-}"
[[ -n "$kernel_version" ]] || { echo "no kernel image was installed" >&2; exit 1; }
apt-get install -y --no-install-recommends "linux-modules-extra-${kernel_version}"
for module in tsm sev-guest; do
  find "/lib/modules/${kernel_version}" -name "${module}.ko*" | grep -q . ||
    { echo "kernel module ${module} is missing for ${kernel_version}" >&2; exit 1; }
done

# sev-snp-measure computes the SNP launch digest; without it the digest is
# reported as not-computed.
SEV_SNP_MEASURE_VERSION="${SEV_SNP_MEASURE_VERSION:-0.0.13}"
if [[ "${FEATURE_SEV_SNP_MEASURE:-true}" == "true" ]]; then
  pip3 install --break-system-packages "sev-snp-measure==${SEV_SNP_MEASURE_VERSION}"
  sev-snp-measure --help >/dev/null
fi

apt-get clean
rm -rf /var/lib/apt/lists/*
