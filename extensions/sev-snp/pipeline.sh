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

GUEST_ARCH=x86_64
PAYLOAD_ENTRYPOINT="${PAYLOAD_ENTRYPOINT:-/payload/run}"
IMAGE_FORMAT="${IMAGE_FORMAT:-direct}"
KERNEL_CMDLINE="${KERNEL_CMDLINE:-console=ttyS0 rdinit=/init}"
FIRMWARE="${FIRMWARE:-/usr/share/ovmf/OVMF.amdsev.fd}"
SEV_VCPUS="${SEV_VCPUS:-1}"
SEV_VCPU_TYPE="${SEV_VCPU_TYPE:-EPYC-v4}"
# Kernel modules of the SEV-SNP guest interface, in load order.
GUEST_MODULES="${GUEST_MODULES-tsm,sev-guest}"
# The qemu profile adds run-qemu.sh, which boots the kernel and the initramfs
# under QEMU outside a TEE; the image and its measurements are the same with
# and without it.
QEMU_RUNNER=false
case "${PROFILES:-}" in
  "") ;;
  qemu) QEMU_RUNNER=true ;;
  *) die "the sev-snp target has the profile qemu, got: ${PROFILES}" ;;
esac
if [[ "$QEMU_RUNNER" != "true" ]]; then
  IFS=',' read -r -a declared <<< "$ARTIFACT_NAMES"
  selected=()
  for name in "${declared[@]}"; do
    [[ "$name" == run-qemu.sh ]] || selected+=("$name")
  done
  ARTIFACT_NAMES="$(IFS=,; printf '%s' "${selected[*]}")"
fi
PIPELINE_TMP="$(mktemp -d)"
export TARGET PIPELINE GUEST_ARCH PAYLOAD_KIND PAYLOAD_SOURCE="${PAYLOAD_SOURCE:-}" PAYLOAD_REF="${PAYLOAD_REF:-}"
export GUEST_MODULES GUEST_MODULES_DIR="${GUEST_MODULES_DIR:-}"
export PAYLOAD_ENTRYPOINT PAYLOAD_ARGS="${PAYLOAD_ARGS:-}" IMAGE_FORMAT KERNEL_CMDLINE
export SEV_VCPUS SEV_VCPU_TYPE QEMU_RUNNER
export FIRMWARE ARTIFACT_NAMES MEASUREMENT_NAMES OUTPUT_DIR PIPELINE_TMP

cleanup() {
  status=$?
  trap - EXIT
  rm -rf -- "$PIPELINE_TMP"
  exit "$status"
}
trap cleanup EXIT

mkdir -p "$OUTPUT_DIR"
rm -f -- "${OUTPUT_DIR:?}/manifest.json" "${OUTPUT_DIR:?}/measurements.json" "${OUTPUT_DIR:?}/SHA256SUMS"
# A build without the qemu profile leaves no runner of an earlier one.
rm -f -- "${OUTPUT_DIR:?}/run-qemu.sh"
run_stages "$script_dir" 10-payload.sh 20-image.sh 30-measure.sh 40-package.sh
