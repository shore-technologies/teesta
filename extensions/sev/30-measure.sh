#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

record_measurement kernel_sha256 sha256 "$(sha256_file "${OUTPUT_DIR}/vmlinuz")" "SHA-256 of vmlinuz"
record_measurement initrd_sha256 sha256 "$(sha256_file "${OUTPUT_DIR}/initrd.cpio.gz")" "SHA-256 of initrd.cpio.gz"
record_measurement cmdline_sha256 sha256 "$(sha256_file "${OUTPUT_DIR}/cmdline.txt")" "SHA-256 of cmdline.txt"

# The SNP launch digest covers the firmware, the vCPU state and, through the
# firmware's hash table, the kernel, initrd and command line.
if ! command -v sev-snp-measure >/dev/null 2>&1; then
  record_not_computed LAUNCH_DIGEST "sev-snp-measure is not installed in the builder"
elif [[ ! -f "$FIRMWARE" ]]; then
  record_not_computed LAUNCH_DIGEST "no SEV firmware binary (OVMF built from AmdSevX64) at ${FIRMWARE}"
else
  digest="$(sev-snp-measure --mode snp --vcpus "$SEV_VCPUS" --vcpu-type "$SEV_VCPU_TYPE" \
    --ovmf "$FIRMWARE" --kernel "${OUTPUT_DIR}/vmlinuz" --initrd "${OUTPUT_DIR}/initrd.cpio.gz" \
    --append "$(<"${OUTPUT_DIR}/cmdline.txt")")" || die "sev-snp-measure could not compute the launch digest"
  firmware_sha256="$(sha256_file "$FIRMWARE")"
  record_input firmware file "${FIRMWARE##*/}" "sha256:${firmware_sha256}"
  record_tool sev-snp-measure "$(sev-snp-measure --version 2>/dev/null | head -n 1)"
  record_measurement LAUNCH_DIGEST sha384 "${digest,,}" \
    "sev-snp-measure --mode snp --vcpus ${SEV_VCPUS} --vcpu-type ${SEV_VCPU_TYPE} with ${FIRMWARE##*/} (sha256:${firmware_sha256}) and kernel hashes"
fi
