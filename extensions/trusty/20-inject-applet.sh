#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"

require_command cp
require_command git
require_command python3
require_command tar

library_root="${TRUSTY_SOURCE_DIR}/trusty/user/base/lib"
app_root="${TRUSTY_SOURCE_DIR}/trusty/user/app/${TRUSTY_APP_NAME}"
mkdir -p "$library_root" "$app_root"

# Every crate that the description of the app lists goes into Trusty's
# library directory: from the applet, from the registry after its checksum
# was checked, or from a commit of a Git repository.
python3 "${script_dir}/app.py" stage "$TRUSTY_APP_CONFIG" "$APPLET_SOURCE_DIR" "$library_root" \
  "${PIPELINE_TMP}/crates" "${PIPELINE_TMP}/crates.json"

rm -rf -- "$app_root"
mkdir -p "$app_root"
cp -R "${APPLET_SOURCE_DIR}/${TRUSTY_APP_PATH}/." "$app_root/"
