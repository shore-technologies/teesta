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

EIF_NAME="${EIF_NAME:-enclave.eif}"
# The qemu profile adds the emulator files to the output; the enclave image is
# the same with and without it.
NITRO_QEMU=false
emulator_files=(run-qemu.sh emulator.Dockerfile)
case "${PROFILES:-}" in
  "") ;;
  qemu) NITRO_QEMU=true ;;
  *) die "the nitro target has the profile qemu, got: ${PROFILES}" ;;
esac
if [[ "$NITRO_QEMU" != "true" ]]; then
  IFS=',' read -r -a declared <<< "$ARTIFACT_NAMES"
  selected=()
  for name in "${declared[@]}"; do
    [[ " ${emulator_files[*]} " == *" ${name} "* ]] || selected+=("$name")
  done
  ARTIFACT_NAMES="$(IFS=,; printf '%s' "${selected[*]}")"
fi
PIPELINE_TMP="$(mktemp -d)"
export TARGET PIPELINE PAYLOAD_KIND PAYLOAD_SOURCE="${PAYLOAD_SOURCE:-}" PAYLOAD_REF="${PAYLOAD_REF:-}" EIF_NAME NITRO_QEMU
export PAYLOAD_ARGS="${PAYLOAD_ARGS:-}"
export PARENT_CONFIG_DIR="${PARENT_CONFIG_DIR:-}"
export ARTIFACT_NAMES MEASUREMENT_NAMES OUTPUT_DIR PIPELINE_TMP

cleanup() {
  status=$?
  trap - EXIT
  rm -rf -- "$PIPELINE_TMP"
  exit "$status"
}
trap cleanup EXIT

mkdir -p "$OUTPUT_DIR"
rm -f -- "${OUTPUT_DIR:?}/manifest.json" "${OUTPUT_DIR:?}/measurements.json" "${OUTPUT_DIR:?}/SHA256SUMS"
# A build without the qemu profile leaves no emulator files of an earlier one.
for file in "${emulator_files[@]}"; do rm -f -- "${OUTPUT_DIR:?}/${file}"; done
run_stages "$script_dir" 10-payload.sh 20-build-eif.sh 30-measure.sh 40-emulator.sh 50-package.sh
