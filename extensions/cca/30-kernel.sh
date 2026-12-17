#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"
# shellcheck source=families/cca/component.sh
source "${script_dir}/component.sh"

# The configuration revision is part of the stamp: a cached kernel that was
# built with another set of options is built again.
stamp="linux=${LINUX_REPO}@${LINUX_COMMIT} config=2"
record_input linux git "$LINUX_REPO" "git:${LINUX_COMMIT}"
if component_cached kernel "$stamp" Image; then
  exit 0
fi
require_command make

# arm64 defconfig plus what the CCA host (KVM realms, tap for kvmtool) and
# the realm guest (RSI, configfs-tsm attestation reports, virtio console,
# net and block over PCI) need; everything built in, no modules. One Image for
# the host and the realm.
log "building Linux ${LINUX_COMMIT}"
fetch_component linux "$LINUX_REPO" "$LINUX_COMMIT"
build="${CACHE_DIR}/src/linux-build"
rm -rf -- "$build"
(
  cd "${CACHE_DIR}/src/linux"
  KBUILD_BUILD_TIMESTAMP="@$(git log -1 --format=%ct)"
  export KBUILD_BUILD_TIMESTAMP KBUILD_BUILD_USER=cca KBUILD_BUILD_HOST=emu
  make ARCH=arm64 O="$build" defconfig
  ./scripts/config --file "${build}/.config" \
    --enable CONFIG_VIRTUALIZATION --enable CONFIG_KVM \
    --enable CONFIG_VIRT_DRIVERS --enable CONFIG_ARM_CCA_GUEST --enable CONFIG_TSM_REPORTS \
    --enable CONFIG_CONFIGFS_FS --enable CONFIG_TUN --enable CONFIG_VIRTIO_NET \
    --enable CONFIG_VIRTIO_PCI --enable CONFIG_VIRTIO_CONSOLE --enable CONFIG_HW_RANDOM_VIRTIO \
    --enable CONFIG_BLK_DEV --enable CONFIG_VIRTIO_BLK \
    --enable CONFIG_BLK_DEV_INITRD --enable CONFIG_RD_GZIP \
    --disable CONFIG_HZ_250 --enable CONFIG_HZ_100 --disable CONFIG_MODULES
  make ARCH=arm64 O="$build" olddefconfig
  # The realm collects its attestation token through ARM_CCA_GUEST and
  # TSM_REPORTS and reads the request disk through VIRTIO_BLK.
  for option in KVM ARM_CCA_GUEST TSM_REPORTS CONFIGFS_FS TUN VIRTIO_NET VIRTIO_CONSOLE VIRTIO_BLK; do
    grep -q "^CONFIG_${option}=y" "${build}/.config" || die "the kernel configuration does not enable CONFIG_${option}"
  done
  make ARCH=arm64 O="$build" -j"$(nproc)" Image
)
install -D "${build}/arch/arm64/boot/Image" "${CACHE_DIR}/out/Image"
component_done kernel "$stamp"
