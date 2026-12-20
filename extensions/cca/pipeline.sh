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
# under QEMU's emulation of Arm CCA, with the runner of the output.
case "${PROFILES:-}" in
  qemu) ;;
  "") die "no profile is selected; the cca target builds its profile qemu" ;;
  *) die "the cca target has the profile qemu, got: ${PROFILES}" ;;
esac

# The stack follows Linaro's CCA-on-QEMU reference (cca-public
# build-instructions, upstream-v5) on QEMU's virt machine; every component
# is pinned to a commit.
GUEST_ARCH=aarch64
GUEST_BUSYBOX="${GUEST_BUSYBOX:-/opt/tee/arm64/bin/busybox}"
PAYLOAD_ENTRYPOINT="${PAYLOAD_ENTRYPOINT:-/payload/run}"
REALM_CMDLINE="${REALM_CMDLINE:-console=hvc0 quiet loglevel=4}"
RMM_REPO="${RMM_REPO:-https://gitlab.com/Linaro/cca-public/rmm.git}"
RMM_COMMIT="${RMM_COMMIT:-34f9356d2b5610916bedb027d012521ba75af56b}"
EDK2_REPO="${EDK2_REPO:-https://github.com/tianocore/edk2.git}"
EDK2_COMMIT="${EDK2_COMMIT:-2970e5699ba6267f3384ffab20f96647578aebc8}"
TFA_REPO="${TFA_REPO:-https://gitlab.com/Linaro/cca-public/tf-a/trusted-firmware-a.git}"
TFA_COMMIT="${TFA_COMMIT:-05b2f6834c7299187aac50765ae02c8a4d7745c8}"
LINUX_REPO="${LINUX_REPO:-https://gitlab.com/Linaro/cca-public/linux.git}"
LINUX_COMMIT="${LINUX_COMMIT:-3c2d5cd06ca0df7f0dbd55d170f305604b74072f}"
DTC_REPO="${DTC_REPO:-https://git.kernel.org/pub/scm/utils/dtc/dtc.git}"
DTC_COMMIT="${DTC_COMMIT:-b6910bec11614980a21e46fbccc35934b671bd81}"
KVMTOOL_REPO="${KVMTOOL_REPO:-https://gitlab.arm.com/linux-arm/kvmtool-cca.git}"
KVMTOOL_COMMIT="${KVMTOOL_COMMIT:-5bcb733a4c5d24449d56ed692751dd88549510d1}"
GUEST_MODULES="${GUEST_MODULES-}"
PIPELINE_TMP="$(mktemp -d)"
export TARGET PIPELINE GUEST_ARCH GUEST_BUSYBOX PAYLOAD_KIND PAYLOAD_SOURCE="${PAYLOAD_SOURCE:-}" PAYLOAD_REF="${PAYLOAD_REF:-}"
export GUEST_MODULES GUEST_MODULES_DIR="${GUEST_MODULES_DIR:-}"
export PAYLOAD_ENTRYPOINT PAYLOAD_ARGS="${PAYLOAD_ARGS:-}" REALM_CMDLINE CACHE_DIR
export RMM_REPO RMM_COMMIT EDK2_REPO EDK2_COMMIT TFA_REPO TFA_COMMIT
export LINUX_REPO LINUX_COMMIT DTC_REPO DTC_COMMIT KVMTOOL_REPO KVMTOOL_COMMIT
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
rm -f -- "${OUTPUT_DIR:?}/manifest.json" "${OUTPUT_DIR:?}/measurements.json" "${OUTPUT_DIR:?}/SHA256SUMS"
run_stages "$script_dir" \
  10-payload.sh \
  20-firmware.sh \
  30-kernel.sh \
  40-kvmtool.sh \
  50-initramfs.sh \
  60-measure.sh \
  70-package.sh
