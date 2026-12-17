#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"
# shellcheck source=scripts/lib/guest.sh
source "${script_dir}/../../scripts/lib/guest.sh"

# The realm's root: busybox, the payload and /init. It is part of the
# initramfs, so of the realm's initial measurement (RIM).
rootfs="${PIPELINE_TMP}/realm"
stage_payload "$rootfs"
install_guest_base "$rootfs" "${script_dir}/realm-net.init"
