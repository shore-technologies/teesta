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
# Each profile of the target is a cloud service, except qemu: it adds
# run-qemu.sh, which boots the disk under QEMU outside a TEE, and is no
# service.
PROFILES="${PROFILES:-}"
[[ -n "$PROFILES" ]] || die "no profile is selected; set profiles to at least one service, or to qemu"
require_command python3

GUEST_ARCH=x86_64
PAYLOAD_ENTRYPOINT="${PAYLOAD_ENTRYPOINT:-/payload/run}"
IMAGE_FORMAT=uki
KERNEL_CMDLINE="${KERNEL_CMDLINE:-console=ttyS0 rdinit=/init}"
FIRMWARE="${FIRMWARE:-/usr/share/ovmf/OVMF.fd}"
DISK_SIZE_MIB="${DISK_SIZE_MIB:-1024}"
GUEST_MODULES="${GUEST_MODULES-}"

# The selected profiles decide which disk formats and which measurements the
# output has, and whether it has the runner. The target declares those of
# every profile. The disk, the image in it and the measurements of a service
# are the same whatever else is selected.
PROFILES="$(python3 "${script_dir}/services.py" names "$PROFILES")" || die "invalid profiles setting"
SERVICES="$(python3 "${script_dir}/services.py" services "$PROFILES")"
profile_artifacts="$(python3 "${script_dir}/services.py" artifacts "$PROFILES")"
service_measurements="$(python3 "${script_dir}/services.py" measurements "$PROFILES")"
QEMU_RUNNER=false
[[ ",${PROFILES}," != *,qemu,* ]] || QEMU_RUNNER=true
selected=()
IFS=',' read -r -a declared <<< "$ARTIFACT_NAMES"
for artifact in "${declared[@]}"; do
  case "$artifact" in
    disk.vhd | disk.raw.tar.gz | run-qemu.sh) [[ ",${profile_artifacts}," == *",${artifact},"* ]] || continue ;;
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
# A build of the qemu profile alone selects no service and so no measurement.
# The package stage wants a list: one without a name is a separator alone.
[[ -n "$MEASUREMENT_NAMES" ]] || MEASUREMENT_NAMES=,

PIPELINE_TMP="$(mktemp -d)"
export TARGET PIPELINE GUEST_ARCH PAYLOAD_KIND PAYLOAD_SOURCE="${PAYLOAD_SOURCE:-}" PAYLOAD_REF="${PAYLOAD_REF:-}"
export GUEST_MODULES GUEST_MODULES_DIR="${GUEST_MODULES_DIR:-}"
export PAYLOAD_ENTRYPOINT PAYLOAD_ARGS="${PAYLOAD_ARGS:-}" IMAGE_FORMAT KERNEL_CMDLINE
export FIRMWARE DISK_SIZE_MIB PROFILES SERVICES QEMU_RUNNER ARTIFACT_NAMES MEASUREMENT_NAMES OUTPUT_DIR PIPELINE_TMP

cleanup() {
  status=$?
  trap - EXIT
  rm -rf -- "$PIPELINE_TMP"
  exit "$status"
}
trap cleanup EXIT

mkdir -p "$OUTPUT_DIR"
rm -f -- "${OUTPUT_DIR:?}/manifest.json" "${OUTPUT_DIR:?}/measurements.json" "${OUTPUT_DIR:?}/SHA256SUMS" \
  "${OUTPUT_DIR:?}/disk.vhd" "${OUTPUT_DIR:?}/disk.raw.tar.gz" "${OUTPUT_DIR:?}/services.json" "${OUTPUT_DIR:?}/run-qemu.sh"
run_stages "$script_dir" 10-payload.sh 20-image.sh 30-disk.sh 40-formats.sh 50-measure.sh 60-package.sh
