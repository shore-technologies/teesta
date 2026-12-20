#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"
# shellcheck source=images/scripts/lib/component.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/component.sh"

out="${CACHE_DIR}/out"
src="${CACHE_DIR}/src"
record_input tf-a git "$TFA_REPO" "git:${TFA_COMMIT}"
record_input edk2 git "$EDK2_REPO" "git:${EDK2_COMMIT}"

# BL33: EDK2 ArmVirtQemuKernel, the RAM-loadable UEFI that TF-A's
# documentation for its qemu platform names. It boots the kernel, the
# initramfs and the command line that QEMU is given.
edk2_stamp="edk2=${EDK2_REPO}@${EDK2_COMMIT} config=1"
if ! component_cached edk2 "$edk2_stamp" QEMU_EFI.fd; then
  require_command make
  log "building EDK2 ${EDK2_COMMIT}"
  fetch_component edk2 "$EDK2_REPO" "$EDK2_COMMIT"
  git -C "${src}/edk2" submodule update -q --init --depth 1
  (
    cd "${src}/edk2"
    # The build time that the firmware states is the time of the commit.
    SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
    export SOURCE_DATE_EPOCH
    make -C BaseTools -j"$(nproc)"
    export GCC_AARCH64_PREFIX="$CROSS_COMPILE" GCC5_AARCH64_PREFIX="$CROSS_COMPILE"
    set +u
    # shellcheck disable=SC1091
    source ./edksetup.sh
    set -u
    build -n "$(nproc)" -a AARCH64 -t GCC -b RELEASE -p ArmVirtPkg/ArmVirtQemuKernel.dsc
  )
  install -D -m 0644 "${src}/edk2/Build/ArmVirtQemuKernel-AArch64/RELEASE_GCC/FV/QEMU_EFI.fd" "${out}/QEMU_EFI.fd"
  component_done edk2 "$edk2_stamp"
fi

# TF-A with OP-TEE as the secure payload (SPD=opteed) in the secure DRAM of
# the virt machine. flash.bin is BL1 followed by the firmware image package
# with BL2, BL31, OP-TEE OS and EDK2, as TF-A's documentation lays it out.
# OP-TEE OS carries the public key of the trusted applications, so its stamp
# is part of this one.
stamp="$(printf 'tfa=%s@%s\n%s\n%s\nconfig=1' "$TFA_REPO" "$TFA_COMMIT" "$edk2_stamp" "$(<"${PIPELINE_TMP}/optee-os.stamp")")"
if component_cached firmware "$stamp" flash.bin; then
  exit 0
fi
require_command make
log "building TF-A ${TFA_COMMIT}"
fetch_component tfa "$TFA_REPO" "$TFA_COMMIT"
(
  cd "${src}/tfa"
  SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
  export SOURCE_DATE_EPOCH
  make -j"$(nproc)" PLAT=qemu SPD=opteed BL32_RAM_LOCATION=tdram \
    BL32="${out}/optee-os/tee-header_v2.bin" BL32_EXTRA1="${out}/optee-os/tee-pager_v2.bin" \
    BL32_EXTRA2="${out}/optee-os/tee-pageable_v2.bin" BL33="${out}/QEMU_EFI.fd" \
    QEMU_USE_GIC_DRIVER=QEMU_GICV3 DEBUG=0 E=0 all fip
  rm -f -- "${out}/flash.bin"
  dd if=build/qemu/release/bl1.bin of="${out}/flash.bin" bs=4096 conv=notrunc status=none
  dd if=build/qemu/release/fip.bin of="${out}/flash.bin" seek=64 bs=4096 conv=notrunc status=none
)
component_done firmware "$stamp"
