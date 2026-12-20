#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"

require_value TARGET
require_value PIPELINE
require_value PAYLOAD_KIND
require_value ARTIFACT_NAMES
require_value MEASUREMENT_NAMES
require_value OUTPUT_DIR
require_value CACHE_DIR

# The qemu profile is the only one, and every build makes it: the stack boots
# under QEMU's emulation of Arm TrustZone, with the runner of the output.
case "${PROFILES:-}" in
  qemu) ;;
  "") die "no profile is selected; the optee target builds its profile qemu" ;;
  *) die "the optee target has the profile qemu, got: ${PROFILES}" ;;
esac
[[ "$PAYLOAD_KIND" == "dir" ]] ||
  die "the optee target takes the project directory as a dir payload, got: ${PAYLOAD_KIND}"
[[ -n "${PAYLOAD_SOURCE:-}" ]] || die "payload_source is not set; pass PAYLOAD=<project directory>"
[[ -d "$PAYLOAD_SOURCE" ]] || die "payload directory not found: ${PAYLOAD_SOURCE}"

# The stack follows the OP-TEE documentation for QEMU's virt machine with
# TrustZone (platform vexpress-qemu_armv8a) and TF-A's for its qemu platform
# with OP-TEE as the secure payload: TF-A loads OP-TEE OS as BL32 and EDK2 as
# BL33, which boots the kernel that QEMU is given. Every component is pinned
# to the commit of a release, with the date of the commit:
#   OP-TEE OS      4.11.0             2026-10-16
#   OP-TEE client  4.11.0             2026-09-25
#   TF-A           v2.14.0            2025-11-24
#   EDK2           edk2-stable202608  2026-08-12, the commit that the cca target builds
#   Linux          v6.18              2025-11-30
GUEST_ARCH=aarch64
GUEST_BUSYBOX="${GUEST_BUSYBOX:-/opt/tee/arm64/bin/busybox}"
OPTEE_CONFIG="${OPTEE_CONFIG:-teesta-optee.toml}"
KERNEL_CMDLINE="${KERNEL_CMDLINE:-console=ttyAMA0 loglevel=4 rdinit=/init}"
OPTEE_OS_REPO="${OPTEE_OS_REPO:-https://github.com/OP-TEE/optee_os.git}"
OPTEE_OS_COMMIT="${OPTEE_OS_COMMIT:-f54190f22611dd5ad5d22546fd4209aa100f56bd}"
OPTEE_CLIENT_REPO="${OPTEE_CLIENT_REPO:-https://github.com/OP-TEE/optee_client.git}"
OPTEE_CLIENT_COMMIT="${OPTEE_CLIENT_COMMIT:-da81fb7b30781029bc9d4acfddc7c60b08deb1f3}"
TFA_REPO="${TFA_REPO:-https://github.com/TrustedFirmware-A/trusted-firmware-a.git}"
TFA_COMMIT="${TFA_COMMIT:-1d5aa939bc8d3d892e2ed9945fa50e36a1a924cc}"
EDK2_REPO="${EDK2_REPO:-https://github.com/tianocore/edk2.git}"
EDK2_COMMIT="${EDK2_COMMIT:-2970e5699ba6267f3384ffab20f96647578aebc8}"
LINUX_REPO="${LINUX_REPO:-https://github.com/torvalds/linux.git}"
LINUX_COMMIT="${LINUX_COMMIT:-7d0a66e4bb9081d75c82ec4957c50034cb0ea449}"
PIPELINE_TMP="$(mktemp -d)"
export TARGET PIPELINE GUEST_ARCH GUEST_BUSYBOX PAYLOAD_KIND PAYLOAD_SOURCE PAYLOAD_REF="${PAYLOAD_REF:-}"
export OPTEE_CONFIG KERNEL_CMDLINE CACHE_DIR
export OPTEE_OS_REPO OPTEE_OS_COMMIT OPTEE_CLIENT_REPO OPTEE_CLIENT_COMMIT
export TFA_REPO TFA_COMMIT EDK2_REPO EDK2_COMMIT LINUX_REPO LINUX_COMMIT
export CROSS_COMPILE="${CROSS_COMPILE:-aarch64-linux-gnu-}"
export ARTIFACT_NAMES MEASUREMENT_NAMES OUTPUT_DIR PIPELINE_TMP

cleanup() {
  status=$?
  trap - EXIT
  rm -rf -- "$PIPELINE_TMP"
  exit "$status"
}
trap cleanup EXIT

mkdir -p "$OUTPUT_DIR" "${CACHE_DIR}/src" "${CACHE_DIR}/out"
# The trusted applications of an earlier build go with its records.
rm -f -- "${OUTPUT_DIR:?}/manifest.json" "${OUTPUT_DIR:?}/measurements.json" "${OUTPUT_DIR:?}/SHA256SUMS" \
  "${OUTPUT_DIR:?}"/*.ta
run_stages "$script_dir" \
  10-config.sh \
  20-optee-os.sh \
  30-apps.sh \
  40-firmware.sh \
  50-kernel.sh \
  60-initramfs.sh \
  70-package.sh
