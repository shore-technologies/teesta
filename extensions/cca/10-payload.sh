#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"
# shellcheck source=images/scripts/lib/guest.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/guest.sh"

# The realm's root: busybox, the payload and /init. It is part of the
# initramfs, so of the realm's initial measurement (RIM).
rootfs="${PIPELINE_TMP}/realm"
stage_payload "$rootfs"
install_guest_base "$rootfs" "${script_dir}/realm-net.init"
