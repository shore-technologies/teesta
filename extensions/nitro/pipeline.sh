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

FAMILY=nitro
EIF_NAME="${EIF_NAME:-enclave.eif}"
NITRO_EMU="${NITRO_EMU:-false}"
GUEST_TOOL="${GUEST_TOOL:-}"
if [[ -z "${PAYLOAD_SOURCE:-}" && -n "$GUEST_TOOL" ]]; then
  PAYLOAD_KIND=none
  PAYLOAD_REF=none
fi
PIPELINE_TMP="$(mktemp -d)"
export TARGET FAMILY PAYLOAD_KIND PAYLOAD_SOURCE="${PAYLOAD_SOURCE:-}" PAYLOAD_REF="${PAYLOAD_REF:-}" EIF_NAME NITRO_EMU
export GUEST_TOOL GUEST_TOOL_REF="${GUEST_TOOL_REF:-}"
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
run_stages "$script_dir" 10-payload.sh 20-build-eif.sh 30-measure.sh 40-emulator.sh 50-package.sh
