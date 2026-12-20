#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"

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

if [[ "$NITRO_QEMU" != "true" ]]; then
  exit 0
fi

# The runner boots the same EIF under QEMU's nitro-enclave machine, so the
# PCRs are those of a real Nitro host; its attestation documents are not.
# The values of the build are written into it: the name of the target and of
# the EIF, and the outbound routes of the vsock table of the parent
# configuration.
outbound_routes=""
if [[ -n "$PARENT_CONFIG_DIR" && -f "${PARENT_CONFIG_DIR}/vsock-table.json" ]]; then
  require_command python3
  outbound_routes="$(python3 - "${PARENT_CONFIG_DIR}/vsock-table.json" <<'PYEOF'
import json
import pathlib
import re
import shlex
import sys

table = json.loads(pathlib.Path(sys.argv[1]).read_text())
if not isinstance(table, dict):
    raise SystemExit("vsock-table.json is not an object of HOST:PORT keys and vsock ports")
routes = []
for address, vsock_port in table.items():
    host, _, port = address.rpartition(":")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", host) or not re.fullmatch(r"[0-9]{1,5}", port) or type(vsock_port) is not int:
        raise SystemExit(f"vsock-table.json: {address!r}: {vsock_port!r} is not HOST:PORT and a vsock port")
    routes.append(f"{vsock_port} {host} {port}")
print(" ".join(shlex.quote(route) for route in routes))
PYEOF
  )"
fi
runner="$(<"${script_dir}/qemu/run-qemu.sh")"
runner="${runner//@TARGET@/"$(printf '%q' "$TARGET")"}"
runner="${runner//@EIF_NAME@/"$(printf '%q' "$EIF_NAME")"}"
printf '%s\n' "${runner//@OUTBOUND_ROUTES@/"$outbound_routes"}" > "${OUTPUT_DIR}/run-qemu.sh"
chmod 0755 "${OUTPUT_DIR}/run-qemu.sh"
install -m 0644 "${script_dir}/qemu/emulator.Dockerfile" "${OUTPUT_DIR}/emulator.Dockerfile"
