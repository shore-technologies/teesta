#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

require_command nitro-cli
image="$(<"${PIPELINE_TMP}/payload-image")"

log "building ${EIF_NAME} from ${image}"
mkdir -p /var/log/nitro_enclaves 2>/dev/null || true
nitro-cli build-enclave --docker-uri "$image" --output-file "${OUTPUT_DIR}/${EIF_NAME}" \
  > "${OUTPUT_DIR}/build.json" || die "nitro-cli build-enclave failed for ${image}"
[[ -s "${OUTPUT_DIR}/${EIF_NAME}" ]] || die "nitro-cli did not write ${EIF_NAME}"
record_tool nitro-cli "$(nitro-cli --version 2>/dev/null | head -n 1)"
