#!/usr/bin/env bash
set -euo pipefail

# shellcheck disable=SC1091 # TEESTA_SCRIPTS_DIR points to the materialized pipeline in the builder
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"
[[ -f "${PIPELINE_TMP}/rootfs/etc/teesta-banner" ]] || die "guest-banner rootfs overlay was not applied"
printf 'guest-banner stage ran\n' > "${OUTPUT_DIR}/guest-banner.txt"
record_extra_file guest-banner.txt