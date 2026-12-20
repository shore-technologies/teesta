#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"

build_script="${TRUSTY_SOURCE_DIR}/trusty/vendor/google/aosp/scripts/build.py"
[[ -f "$build_script" ]] || die "Trusty build.py not found: ${build_script}"
require_command python3

log "building Trusty project ${TRUSTY_PROJECT} (build.py only; no test targets are run)"
cd "$TRUSTY_SOURCE_DIR"
# The variables that the description of the app sets for the build.
mapfile -t build_env < <(python3 "${script_dir}/app.py" env "$TRUSTY_APP_CONFIG")
env "${build_env[@]}" python3 "$build_script" "$TRUSTY_PROJECT"
