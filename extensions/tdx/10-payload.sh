#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"
# shellcheck source=scripts/lib/guest.sh
source "${script_dir}/../../scripts/lib/guest.sh"

rootfs="${PIPELINE_TMP}/rootfs"
stage_payload "$rootfs"
install_guest_base "$rootfs"
