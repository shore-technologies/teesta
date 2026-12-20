#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The runner of the qemu profile, with the value of the build written into it.
runner="$(<"${script_dir}/qemu/run-qemu.sh")"
printf '%s\n' "${runner//@TARGET@/"$(printf '%q' "$TARGET")"}" > "${OUTPUT_DIR}/run-qemu.sh"
chmod 0755 "${OUTPUT_DIR}/run-qemu.sh"

exec bash "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/package.sh"
