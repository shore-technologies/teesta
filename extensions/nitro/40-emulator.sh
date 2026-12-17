#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

# The parent-side relay configuration of the image (its vsock table and
# allowlist) travels with the EIF when the target supplies one.
if [[ -n "$PARENT_CONFIG_DIR" ]]; then
  [[ -d "$PARENT_CONFIG_DIR" ]] || die "parent configuration directory not found: ${PARENT_CONFIG_DIR}"
  for file in vsock-table.json vsock-proxy.yaml vsock-routes; do
    rm -f -- "${OUTPUT_DIR:?}/${file}"
    [[ ! -f "${PARENT_CONFIG_DIR}/${file}" ]] || {
      cp "${PARENT_CONFIG_DIR}/${file}" "${OUTPUT_DIR}/${file}"
      record_extra_file "$file"
    }
  done
fi

if [[ "$NITRO_EMU" != "true" ]]; then
  exit 0
fi

# The emulator boots the same EIF under QEMU's nitro-enclave machine, so the
# PCRs are those of a real Nitro host; its attestation documents are not.
install -m 0755 "${script_dir}/emu/run-emu.sh" "${OUTPUT_DIR}/run-emu.sh"
install -m 0644 "${script_dir}/emu/emulator.Dockerfile" "${OUTPUT_DIR}/emulator.Dockerfile"
