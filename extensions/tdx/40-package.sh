#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"
# shellcheck source=images/scripts/lib/guest.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/guest.sh"

artifact_declared() {
  [[ ",${ARTIFACT_NAMES}," == *",$1,"* ]]
}

# MRTD is computed for one firmware binary, and RTMR1 and RTMR2 for a direct
# boot with a minimum of guest memory. The firmware and these parameters are
# part of the output, so that a host can launch exactly what was measured.
if artifact_declared firmware.fd; then
  [[ -f "$FIRMWARE" ]] ||
    die "no TDVF firmware binary at ${FIRMWARE} for the firmware.fd artifact"
  install -m 0644 "$FIRMWARE" "${OUTPUT_DIR}/firmware.fd"
fi
if artifact_declared launch.json; then
  artifact_declared firmware.fd || die "the launch.json artifact needs the firmware.fd artifact"
  require_command python3
  TDX_VCPUS="$TDX_VCPUS" TDX_MIN_MEMORY_MIB="$TDX_MIN_MEMORY_MIB" python3 - "${OUTPUT_DIR}/launch.json" <<'PYEOF'
import json
import os
import pathlib
import sys

vcpus = os.environ["TDX_VCPUS"]
if not vcpus.isdigit() or int(vcpus) < 1:
    raise SystemExit(f"tdx_vcpus must be a positive number, got {vcpus!r}")
memory = os.environ["TDX_MIN_MEMORY_MIB"]
if not memory.isdigit() or int(memory) < 256:
    raise SystemExit(f"tdx_min_memory_mib must be a number of at least 256, got {memory!r}")
launch = {
    "version": 1,
    "tee": "tdx",
    "firmware": "firmware.fd",
    "kernel": "vmlinuz",
    "initrd": "initrd.cpio.gz",
    "cmdline": "cmdline.txt",
    "vcpus": int(vcpus),
    "minMemoryMiB": int(memory),
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(launch, indent=2, sort_keys=True) + "\n")
PYEOF
fi

# The runner of the qemu profile boots the kernel and the initramfs outside a
# TEE, with the vCPUs and the memory of the launch parameters. The firmware
# of the output belongs to the measured launch and is not booted there.
if [[ "$QEMU_RUNNER" == "true" ]]; then
  install_qemu_runner kernel "$TDX_MIN_MEMORY_MIB" "$TDX_VCPUS"
fi

exec bash "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/package.sh"
