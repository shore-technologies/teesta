#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

# The realm token reports sha-256 measurements. The RIM covers the realm's
# kernel, initramfs and command line as the VMM (kvmtool) lays them out,
# together with its device tree and realm parameters.
record_measurement realm_kernel_sha256 sha256 "$(sha256_file "${OUTPUT_DIR}/Image")" "SHA-256 of Image"
record_measurement realm_initrd_sha256 sha256 "$(sha256_file "${OUTPUT_DIR}/realm-initrd.cpio.gz")" \
  "SHA-256 of realm-initrd.cpio.gz"
record_measurement realm_cmdline_sha256 sha256 "$(sha256_file "${OUTPUT_DIR}/realm-cmdline.txt")" \
  "SHA-256 of realm-cmdline.txt"
record_not_computed RIM "the realm initial measurement depends on the memory layout, device tree and realm parameters kvmtool generates at launch; no offline calculator for it is available in the builder"
