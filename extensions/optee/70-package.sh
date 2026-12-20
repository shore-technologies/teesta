#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"

config="${PIPELINE_TMP}/optee-config.json"

# What a verifier compares: the firmware with OP-TEE OS and the public key of
# the trusted applications, the normal world, and each trusted application.
record_measurement flash_sha256 sha256 "$(sha256_file "${OUTPUT_DIR}/flash.bin")" "SHA-256 of flash.bin"
record_measurement kernel_sha256 sha256 "$(sha256_file "${OUTPUT_DIR}/Image")" "SHA-256 of Image"
record_measurement initrd_sha256 sha256 "$(sha256_file "${OUTPUT_DIR}/initrd.cpio.gz")" "SHA-256 of initrd.cpio.gz"
record_measurement cmdline_sha256 sha256 "$(sha256_file "${OUTPUT_DIR}/cmdline.txt")" "SHA-256 of cmdline.txt"
while IFS=$'\t' read -r uuid _; do
  record_measurement "ta_${uuid}_sha256" sha256 "$(sha256_file "${OUTPUT_DIR}/${uuid}.ta")" "SHA-256 of ${uuid}.ta"
done < "${PIPELINE_TMP}/tas.tsv"

# The optee section of the manifest: which key signed, and the applications.
python3 - "$config" "${PIPELINE_TMP}/tas.tsv" "${PIPELINE_TMP}/pipeline.json" <<'PYEOF'
import json
import pathlib
import sys

config = json.loads(pathlib.Path(sys.argv[1]).read_text())
applications = [line.split("\t") for line in pathlib.Path(sys.argv[2]).read_text().splitlines() if line]
kind = config["signing"]["kind"]
section = {
    "config": config["file"],
    "platform": "vexpress-qemu_armv8a",
    "signing_key": kind,
    "start": config["start"],
    "trusted_applications": [{"uuid": uuid, "path": path, "file": f"{uuid}.ta"} for uuid, path in applications],
}
if kind == "optee-development":
    section["signing_key_note"] = (
        "OP-TEE's development key is public: its signature says nothing about who built a trusted application"
    )
if config["host"]:
    section["host"] = config["host"]
pathlib.Path(sys.argv[3]).write_text(json.dumps(section, indent=2, sort_keys=True) + "\n")
PYEOF

# The runner of the qemu profile, with the values of the build written into
# it, each as one word in single quotes.
declare -A values=([TARGET]="$TARGET" [CMDLINE]="$(<"${OUTPUT_DIR}/cmdline.txt")")
quote="'"
escaped="'\\''"
while IFS= read -r line; do
  if [[ "$line" =~ ^([a-z_]+)=@([A-Z_]+)@$ ]]; then
    [[ -n "${values[${BASH_REMATCH[2]}]+set}" ]] || die "run-qemu.sh asks for a value that the build does not have: ${BASH_REMATCH[2]}"
    value="${values[${BASH_REMATCH[2]}]}"
    value=${value//"$quote"/"$escaped"}
    line="${BASH_REMATCH[1]}='${value}'"
  fi
  printf '%s\n' "$line"
done < "${script_dir}/qemu/run-qemu.sh" > "${OUTPUT_DIR}/run-qemu.sh"
chmod 0755 "${OUTPUT_DIR}/run-qemu.sh"

exec bash "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/package.sh"
