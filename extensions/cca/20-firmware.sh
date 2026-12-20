#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"
# shellcheck source=images/scripts/lib/component.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/component.sh"

out="${CACHE_DIR}/out"
src="${CACHE_DIR}/src"
stamp="$(printf 'rmm=%s@%s\nedk2=%s@%s\ntfa=%s@%s' \
  "$RMM_REPO" "$RMM_COMMIT" "$EDK2_REPO" "$EDK2_COMMIT" "$TFA_REPO" "$TFA_COMMIT")"
record_input rmm git "$RMM_REPO" "git:${RMM_COMMIT}"
record_input edk2 git "$EDK2_REPO" "git:${EDK2_COMMIT}"
record_input tf-a git "$TFA_REPO" "git:${TFA_COMMIT}"
if component_cached firmware "$stamp" flash.bin; then
  exit 0
fi
require_command cmake
require_command make

# Only the submodules the RMM firmware build uses: not the unit-test and
# SPDM emulator trees.
log "building TF-RMM ${RMM_COMMIT}"
fetch_component rmm "$RMM_REPO" "$RMM_COMMIT"
git -C "${src}/rmm" submodule update -q --init --depth 1 ext/mbedtls ext/qcbor ext/t_cose ext/libspdm
cmake -DRMM_CONFIG=qemu_virt_defcfg -DCMAKE_BUILD_TYPE=Release -DLOG_LEVEL=20 \
  -DCROSS_COMPILE="$CROSS_COMPILE" -S "${src}/rmm" -B "${src}/rmm/build"
cmake --build "${src}/rmm/build" -j"$(nproc)"
install -D "${src}/rmm/build/Release/rmm.img" "${out}/rmm.img"

# BL33: EDK2 ArmVirtQemuKernel, the RAM-loadable UEFI TF-A's qemu platform
# expects at 0x60000000 (a flash/XIP ArmVirtQemu build hangs silently there).
log "building EDK2 ${EDK2_COMMIT}"
fetch_component edk2 "$EDK2_REPO" "$EDK2_COMMIT"
git -C "${src}/edk2" submodule update -q --init --depth 1
(
  cd "${src}/edk2"
  make -C BaseTools -j"$(nproc)"
  export GCC_AARCH64_PREFIX="$CROSS_COMPILE" GCC5_AARCH64_PREFIX="$CROSS_COMPILE"
  set +u
  # shellcheck disable=SC1091
  source ./edksetup.sh
  set -u
  build -n "$(nproc)" -a AARCH64 -t GCC -b RELEASE -p ArmVirtPkg/ArmVirtQemuKernel.dsc
)
install -D "${src}/edk2/Build/ArmVirtQemuKernel-AArch64/RELEASE_GCC/FV/QEMU_EFI.fd" "${out}/QEMU_EFI.fd"

# TF-A cca/v13 only builds the RMM manifest's PCIe root complexes for
# PLAT=qemu_sbsa: on virt the loops over rc_data never run but must still
# compile, the RMM carve-out allocator needs RMM_PAYLOAD_LIMIT, and an empty
# device address range list must be encoded as {0, NULL, checksum 0} or RMM
# fails boot with "Device address ranges data error".
log "building TF-A ${TFA_COMMIT}"
fetch_component tfa "$TFA_REPO" "$TFA_COMMIT"
(
  cd "${src}/tfa"
  sed -i '/^#ifdef PLAT_qemu$/,/^#elif PLAT_qemu_sbsa$/s|^#define QEMU_RMM_RC_COUNT\t0$|&\nstatic const struct root_complex_info rc_data[1];|' plat/qemu/common/qemu_common.c
  grep -q '^static const struct root_complex_info rc_data\[1\];' plat/qemu/common/qemu_common.c
  sed -i 's|^#define RMM_LIMIT\t\t\t(RMM_BASE + PLAT_QEMU_RMM_SIZE)$|&\n#define PLAT_ARM_RMM_PAYLOAD_SIZE\tUL(0x600000)\n#define RMM_PAYLOAD_LIMIT\t\t(RMM_BASE + PLAT_ARM_RMM_PAYLOAD_SIZE)|' plat/qemu/qemu/include/platform_def.h
  grep -q '^#define RMM_PAYLOAD_LIMIT' plat/qemu/qemu/include/platform_def.h
  sed -i 's|^\(\s*\)manifest->plat_ncoh_region.checksum = ~checksum + 1UL;$|&\n\1if (num_ncoh_regions == 0UL) {\n\1\tmanifest->plat_ncoh_region.banks = NULL;\n\1\tmanifest->plat_ncoh_region.checksum = 0UL;\n\1}|' plat/qemu/common/qemu_common.c
  grep -q 'plat_ncoh_region.banks = NULL;' plat/qemu/common/qemu_common.c
  # QEMU -cpu max implements FPMR, PIE/POE, TCR2, SCTLR2, GCS, ...: EL3 must
  # enable each one (runtime-detected, =2) or the host traps on first use.
  make -j"$(nproc)" PLAT=qemu ENABLE_RME=1 RMM="${out}/rmm.img" E=0 \
    BL33="${out}/QEMU_EFI.fd" QEMU_USE_GIC_DRIVER=QEMU_GICV3 \
    RME_GPT_BITLOCK_BLOCK=1 RMM_V1_COMPAT=0 DEBUG=0 LOG_LEVEL=40 \
    ENABLE_FEAT_FGT=2 ENABLE_FEAT_HCX=2 ENABLE_FEAT_FPMR=2 ENABLE_FEAT_TCR2=2 \
    ENABLE_FEAT_S1PIE=2 ENABLE_FEAT_S2PIE=2 ENABLE_FEAT_S1POE=2 ENABLE_FEAT_S2POE=2 \
    ENABLE_FEAT_SCTLR2=2 ENABLE_FEAT_THE=2 ENABLE_FEAT_GCS=2 ENABLE_FEAT_ECV=2 ENABLE_FEAT_CSV2_2=2 all fip
  rm -f -- "${out}/flash.bin"
  dd if=build/qemu/release/bl1.bin of="${out}/flash.bin" bs=4096 conv=notrunc status=none
  dd if=build/qemu/release/fip.bin of="${out}/flash.bin" seek=64 bs=4096 conv=notrunc status=none
)
component_done firmware "$stamp"
