#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"
# shellcheck source=scripts/lib/guest.sh
source "${script_dir}/../../scripts/lib/guest.sh"

log "building ${IMAGE_FORMAT} guest image for ${TARGET}"
build_guest_image "$OUTPUT_DIR" "${PIPELINE_TMP}/rootfs"
