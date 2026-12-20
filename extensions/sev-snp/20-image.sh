#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"
# shellcheck source=images/scripts/lib/guest.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/guest.sh"

log "building ${IMAGE_FORMAT} guest image for ${TARGET}"
build_guest_image "$OUTPUT_DIR" "${PIPELINE_TMP}/rootfs"
