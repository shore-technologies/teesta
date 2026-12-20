#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"
# shellcheck source=images/scripts/lib/guest.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/guest.sh"

artifact_declared() {
  [[ ",${ARTIFACT_NAMES}," == *",$1,"* ]]
}

# The launch digest is computed for one firmware binary and one set of launch
# parameters. Both are part of the output, so that a host can launch exactly
# what was measured.
if artifact_declared firmware.fd; then
  [[ -f "$FIRMWARE" ]] ||
    die "no SEV firmware binary (OVMF built from AmdSevX64) at ${FIRMWARE} for the firmware.fd artifact"
  install -m 0644 "$FIRMWARE" "${OUTPUT_DIR}/firmware.fd"
fi
if artifact_declared launch.json; then
  artifact_declared firmware.fd || die "the launch.json artifact needs the firmware.fd artifact"
  require_command python3
  SEV_VCPUS="$SEV_VCPUS" SEV_VCPU_TYPE="$SEV_VCPU_TYPE" python3 - "${OUTPUT_DIR}/launch.json" <<'PYEOF'
import json
import os
import pathlib
import sys

vcpus = os.environ["SEV_VCPUS"]
if not vcpus.isdigit() or int(vcpus) < 1:
    raise SystemExit(f"sev_vcpus must be a positive number, got {vcpus!r}")
launch = {
    "version": 1,
    "tee": "sev-snp",
    "firmware": "firmware.fd",
    "kernel": "vmlinuz",
    "initrd": "initrd.cpio.gz",
    "cmdline": "cmdline.txt",
    "vcpus": int(vcpus),
    "cpuModel": os.environ["SEV_VCPU_TYPE"],
    "kernelHashes": True,
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(launch, indent=2, sort_keys=True) + "\n")
PYEOF
fi

# The runner of the qemu profile boots the kernel and the initramfs outside a
# TEE, with the vCPUs of the launch parameters. The firmware of the output
# belongs to the measured launch and is not booted there.
if [[ "$QEMU_RUNNER" == "true" ]]; then
  install_qemu_runner kernel 1024 "$SEV_VCPUS"
fi

exec bash "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/package.sh"
