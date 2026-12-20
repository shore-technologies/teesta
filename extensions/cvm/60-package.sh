#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"
# shellcheck source=images/scripts/lib/guest.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/guest.sh"

artifact_declared() {
  [[ ",${ARTIFACT_NAMES}," == *",$1,"* ]]
}

python3 "${script_dir}/services.py" write "$PROFILES" "${OUTPUT_DIR}/services.json"

# A UEFI firmware and the parameters for booting the disk under QEMU outside
# a TEE. The firmware is no part of any measurement of this target: every
# service boots the disk with the firmware of its provider.
if artifact_declared firmware.fd; then
  [[ -f "$FIRMWARE" ]] || die "no UEFI firmware binary at ${FIRMWARE} for the firmware.fd artifact"
  install -m 0644 "$FIRMWARE" "${OUTPUT_DIR}/firmware.fd"
  record_input firmware file "${FIRMWARE##*/}" "sha256:$(sha256_file "$FIRMWARE")"
fi
if artifact_declared launch.json; then
  artifact_declared firmware.fd || die "the launch.json artifact needs the firmware.fd artifact"
  printf '%s\n' '{' '  "boot": "disk",' '  "disk": "disk.raw",' '  "firmware": "firmware.fd",' '  "vcpus": 1,' '  "version": 1' '}' \
    > "${OUTPUT_DIR}/launch.json"
fi

# The runner of the qemu profile boots the disk through that firmware, with
# the vCPUs of launch.json. It attaches a software TPM where one is
# installed, so that the stub of the image has a PCR 11 to extend.
if [[ "$QEMU_RUNNER" == "true" ]]; then
  install_qemu_runner disk 1024 1
fi

exec bash "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/package.sh"
