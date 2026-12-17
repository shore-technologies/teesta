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
require_value SERVICES
require_command python3

FAMILY=cvm
GUEST_ARCH=x86_64
PAYLOAD_ENTRYPOINT="${PAYLOAD_ENTRYPOINT:-/payload/run}"
IMAGE_FORMAT=uki
KERNEL_CMDLINE="${KERNEL_CMDLINE:-console=ttyS0 rdinit=/init}"
FIRMWARE="${FIRMWARE:-/usr/share/ovmf/OVMF.fd}"
DISK_SIZE_MIB="${DISK_SIZE_MIB:-1024}"
GUEST_TOOL="${GUEST_TOOL:-}"
GUEST_MODULES="${GUEST_MODULES-}"
REQUEST_WAIT="${REQUEST_WAIT:-}"
if [[ -z "${PAYLOAD_SOURCE:-}" && -n "$GUEST_TOOL" ]]; then
  PAYLOAD_KIND=none
  PAYLOAD_REF=none
fi

# The selected services decide which disk formats and which measurements the
# output has. The target declares those of every service.
SERVICES="$(python3 "${script_dir}/services.py" names "$SERVICES")" || die "invalid services setting"
service_artifacts="$(python3 "${script_dir}/services.py" artifacts "$SERVICES")"
service_measurements="$(python3 "${script_dir}/services.py" measurements "$SERVICES")"
selected=()
IFS=',' read -r -a declared <<< "$ARTIFACT_NAMES"
for artifact in "${declared[@]}"; do
  case "$artifact" in
    disk.vhd | disk.raw.tar.gz) [[ ",${service_artifacts}," == *",${artifact},"* ]] || continue ;;
  esac
  selected+=("$artifact")
done
ARTIFACT_NAMES="$(IFS=,; printf '%s' "${selected[*]}")"
selected=()
IFS=',' read -r -a declared <<< "$MEASUREMENT_NAMES"
for measurement in "${declared[@]}"; do
  [[ "$measurement" != *.* || ",${service_measurements}," == *",${measurement},"* ]] || continue
  selected+=("$measurement")
done
MEASUREMENT_NAMES="$(IFS=,; printf '%s' "${selected[*]}")"

PIPELINE_TMP="$(mktemp -d)"
export TARGET FAMILY GUEST_ARCH PAYLOAD_KIND PAYLOAD_SOURCE="${PAYLOAD_SOURCE:-}" PAYLOAD_REF="${PAYLOAD_REF:-}"
export GUEST_TOOL GUEST_TOOL_REF="${GUEST_TOOL_REF:-}" GUEST_MODULES GUEST_MODULES_DIR="${GUEST_MODULES_DIR:-}"
export PAYLOAD_ENTRYPOINT PAYLOAD_ARGS="${PAYLOAD_ARGS:-}" IMAGE_FORMAT KERNEL_CMDLINE REQUEST_WAIT
export FIRMWARE DISK_SIZE_MIB SERVICES ARTIFACT_NAMES MEASUREMENT_NAMES OUTPUT_DIR PIPELINE_TMP

cleanup() {
  status=$?
  trap - EXIT
  rm -rf -- "$PIPELINE_TMP"
  exit "$status"
}
trap cleanup EXIT

mkdir -p "$OUTPUT_DIR"
rm -f -- "${OUTPUT_DIR:?}/manifest.json" "${OUTPUT_DIR:?}/measurements.json" "${OUTPUT_DIR:?}/SHA256SUMS" \
  "${OUTPUT_DIR:?}/disk.vhd" "${OUTPUT_DIR:?}/disk.raw.tar.gz" "${OUTPUT_DIR:?}/services.json"
run_stages "$script_dir" 10-payload.sh 20-image.sh 30-disk.sh 40-formats.sh 50-measure.sh 60-package.sh
