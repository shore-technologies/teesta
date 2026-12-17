#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

require_value TARGET
require_value PAYLOAD_KIND
require_value ARTIFACT_NAMES
require_value MEASUREMENT_NAMES
require_value OUTPUT_DIR

FAMILY=sev
GUEST_ARCH=x86_64
PAYLOAD_ENTRYPOINT="${PAYLOAD_ENTRYPOINT:-/payload/run}"
IMAGE_FORMAT="${IMAGE_FORMAT:-direct}"
KERNEL_CMDLINE="${KERNEL_CMDLINE:-console=ttyS0 rdinit=/init}"
FIRMWARE="${FIRMWARE:-/usr/share/ovmf/OVMF.amdsev.fd}"
SEV_VCPUS="${SEV_VCPUS:-1}"
SEV_VCPU_TYPE="${SEV_VCPU_TYPE:-EPYC-v4}"
GUEST_TOOL="${GUEST_TOOL:-}"
# Kernel modules of the SEV-SNP guest interface, in load order.
GUEST_MODULES="${GUEST_MODULES-tsm,sev-guest}"
if [[ -z "${PAYLOAD_SOURCE:-}" && -n "$GUEST_TOOL" ]]; then
  PAYLOAD_KIND=none
  PAYLOAD_REF=none
fi
PIPELINE_TMP="$(mktemp -d)"
export TARGET FAMILY GUEST_ARCH PAYLOAD_KIND PAYLOAD_SOURCE="${PAYLOAD_SOURCE:-}" PAYLOAD_REF="${PAYLOAD_REF:-}"
export GUEST_TOOL GUEST_TOOL_REF="${GUEST_TOOL_REF:-}" GUEST_MODULES GUEST_MODULES_DIR="${GUEST_MODULES_DIR:-}"
export PAYLOAD_ENTRYPOINT PAYLOAD_ARGS="${PAYLOAD_ARGS:-}" IMAGE_FORMAT KERNEL_CMDLINE
export SEV_VCPUS SEV_VCPU_TYPE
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
run_stages "$script_dir" 10-payload.sh 20-image.sh 30-measure.sh 40-package.sh
