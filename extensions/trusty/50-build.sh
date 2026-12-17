#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

build_script="${TRUSTY_SOURCE_DIR}/trusty/vendor/google/aosp/scripts/build.py"
[[ -f "$build_script" ]] || die "Trusty build.py not found: ${build_script}"
require_command python3

log "building Trusty project ${TRUSTY_PROJECT} (build.py only; no test targets are run)"
cd "$TRUSTY_SOURCE_DIR"
IFS=',' read -r -a build_env <<< "$TRUSTY_BUILD_ENV"
for assignment in "${build_env[@]}"; do
  [[ "$assignment" == [A-Za-z_]*=* ]] || die "TRUSTY_BUILD_ENV entries must be NAME=VALUE, got: ${assignment}"
done
env "${build_env[@]}" python3 "$build_script" "$TRUSTY_PROJECT"
