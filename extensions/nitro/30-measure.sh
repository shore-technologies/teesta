#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

require_command python3

# PCR8 is the signing certificate's measurement; an unsigned EIF has none
# and the enclave reports it as zero.
python3 - "${OUTPUT_DIR}/build.json" "${OUTPUT_DIR}/pcrs.json" "${PIPELINE_TMP}/pcrs.tsv" <<'PYEOF'
import json
import pathlib
import re
import sys

build = json.loads(pathlib.Path(sys.argv[1]).read_text())
measured = build.get("Measurements") or {}
pcrs = {}
for name in ("PCR0", "PCR1", "PCR2"):
    value = str(measured.get(name, "")).lower()
    if not re.fullmatch(r"[0-9a-f]{96}", value):
        raise SystemExit(f"nitro-cli output has no SHA-384 {name}")
    pcrs[name] = value
pcrs["PCR8"] = str(measured.get("PCR8", "0" * 96)).lower()
pathlib.Path(sys.argv[2]).write_text(json.dumps(pcrs, indent=2) + "\n")
pathlib.Path(sys.argv[3]).write_text(
    "".join(f"{name}\t{value}\t{'signed' if name in measured else 'unsigned'}\n" for name, value in pcrs.items())
)
PYEOF

while IFS=$'\t' read -r name value signed; do
  if [[ "$name" == PCR8 && "$signed" == unsigned ]]; then
    record_measurement "$name" sha384 "$value" "zero: the EIF is not signed"
  else
    record_measurement "$name" sha384 "$value" "nitro-cli build-enclave"
  fi
done < "${PIPELINE_TMP}/pcrs.tsv"
