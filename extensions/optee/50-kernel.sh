#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"
# shellcheck source=images/scripts/lib/component.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/component.sh"

# The configuration revision is part of the stamp: a cached kernel that was
# built with another set of options is built again.
stamp="linux=${LINUX_REPO}@${LINUX_COMMIT} config=1"
record_input linux git "$LINUX_REPO" "git:${LINUX_COMMIT}"
if component_cached kernel "$stamp" Image; then
  exit 0
fi
require_command make

# arm64 defconfig plus the TEE subsystem with the OP-TEE driver, which
# tee-supplicant and the client library reach through /dev/tee0 and
# /dev/teepriv0; everything built in, no modules.
log "building Linux ${LINUX_COMMIT}"
fetch_component linux "$LINUX_REPO" "$LINUX_COMMIT"
build="${CACHE_DIR}/src/linux-build"
rm -rf -- "$build"
(
  cd "${CACHE_DIR}/src/linux"
  KBUILD_BUILD_TIMESTAMP="@$(git log -1 --format=%ct)"
  export KBUILD_BUILD_TIMESTAMP KBUILD_BUILD_USER=optee KBUILD_BUILD_HOST=teesta
  make ARCH=arm64 O="$build" defconfig
  ./scripts/config --file "${build}/.config" \
    --enable CONFIG_TEE --enable CONFIG_OPTEE \
    --enable CONFIG_BLK_DEV_INITRD --enable CONFIG_RD_GZIP \
    --enable CONFIG_DEVTMPFS --enable CONFIG_SERIAL_AMBA_PL011 --enable CONFIG_SERIAL_AMBA_PL011_CONSOLE \
    --disable CONFIG_HZ_250 --enable CONFIG_HZ_100 --disable CONFIG_MODULES
  make ARCH=arm64 O="$build" olddefconfig
  for option in TEE OPTEE BLK_DEV_INITRD RD_GZIP DEVTMPFS SERIAL_AMBA_PL011_CONSOLE; do
    grep -q "^CONFIG_${option}=y" "${build}/.config" || die "the kernel configuration does not enable CONFIG_${option}"
  done
  make ARCH=arm64 O="$build" -j"$(nproc)" Image
)
install -D -m 0644 "${build}/arch/arm64/boot/Image" "${CACHE_DIR}/out/Image"
component_done kernel "$stamp"
