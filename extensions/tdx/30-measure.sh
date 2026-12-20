#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"

require_command python3

record_measurement kernel_sha384 sha384 "$(sha384_file "${OUTPUT_DIR}/vmlinuz")" "SHA-384 of vmlinuz"
record_measurement initrd_sha384 sha384 "$(sha384_file "${OUTPUT_DIR}/initrd.cpio.gz")" "SHA-384 of initrd.cpio.gz"
record_measurement cmdline_sha384 sha384 "$(sha384_file "${OUTPUT_DIR}/cmdline.txt")" "SHA-384 of cmdline.txt"
if [[ -f "${OUTPUT_DIR}/guest.efi" ]]; then
  record_measurement uki_sha384 sha384 "$(sha384_file "${OUTPUT_DIR}/guest.efi")" "SHA-384 of guest.efi"
fi

# MRTD covers the firmware only; it is computed when a TDVF binary is at hand.
if [[ ! -f "$FIRMWARE" ]]; then
  record_not_computed MRTD "no TDVF firmware binary at ${FIRMWARE}; MRTD measures the firmware the host launches the TD with"
elif mrtd="$(python3 "${script_dir}/mrtd.py" "$FIRMWARE" 2> "${PIPELINE_TMP}/mrtd.err")"; then
  firmware_sha256="$(sha256_file "$FIRMWARE")"
  record_input firmware file "${FIRMWARE##*/}" "sha256:${firmware_sha256}"
  record_measurement MRTD sha384 "$mrtd" \
    "TDH.MEM.PAGE.ADD/TDH.MR.EXTEND replay of the TDVF metadata sections of ${FIRMWARE##*/} (sha256:${firmware_sha256}), QEMU/KVM page order"
else
  record_not_computed MRTD "$(head -n 1 "${PIPELINE_TMP}/mrtd.err")"
fi

record_not_computed RTMR0 "depends on the TD configuration chosen by the host (TD HOB, ACPI tables, boot variables), not on the image alone"

# RTMR1/RTMR2 need a replay of the firmware and EFI stub event log.
if command -v tdx-measure >/dev/null 2>&1; then
  python3 - "$OUTPUT_DIR" "${PIPELINE_TMP}/tdx-measure.json" <<'PYEOF'
import json
import pathlib
import sys

output = pathlib.Path(sys.argv[1])
metadata = {
    "direct": {
        "kernel": str(output / "vmlinuz"),
        "initrd": str(output / "initrd.cpio.gz"),
        "cmdline": (output / "cmdline.txt").read_text(),
    }
}
pathlib.Path(sys.argv[2]).write_text(json.dumps(metadata))
PYEOF
  tdx-measure --runtime-only --json-file "${PIPELINE_TMP}/rtmr.json" "${PIPELINE_TMP}/tdx-measure.json" >/dev/null ||
    die "tdx-measure could not compute RTMR1/RTMR2"
  mapfile -t rtmr < <(python3 - "${PIPELINE_TMP}/rtmr.json" <<'PYEOF'
import json
import pathlib
import sys

measurements = json.loads(pathlib.Path(sys.argv[1]).read_text())
for key in ("rtmr1", "rtmr2"):
    print(measurements[key])
PYEOF
  )
  tool_version="$(tdx-measure --version 2>/dev/null | head -n 1)"
  record_tool tdx-measure "$tool_version"
  method="${tool_version} --runtime-only: QEMU direct boot of vmlinuz, initrd.cpio.gz and cmdline.txt with more than 2.75 GiB of guest memory"
  record_measurement RTMR1 sha384 "${rtmr[0]}" "$method"
  record_measurement RTMR2 sha384 "${rtmr[1]}" "$method"
else
  for register in RTMR1 RTMR2; do
    record_not_computed "$register" "tdx-measure is not installed in the builder; the event log replay is not reimplemented here"
  done
fi
