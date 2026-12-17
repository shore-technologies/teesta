#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"
# shellcheck source=families/cca/component.sh
source "${script_dir}/component.sh"

stamp="$(printf 'dtc=%s@%s\nkvmtool=%s@%s' "$DTC_REPO" "$DTC_COMMIT" "$KVMTOOL_REPO" "$KVMTOOL_COMMIT")"
record_input dtc git "$DTC_REPO" "git:${DTC_COMMIT}"
record_input kvmtool git "$KVMTOOL_REPO" "git:${KVMTOOL_COMMIT}"
if component_cached kvmtool "$stamp" lkvm; then
  exit 0
fi
require_command make
require_command file

# dtc v1.6.1 as Linaro pins it; newer GCC needs -Wno-error for it and kvmtool.
log "building kvmtool ${KVMTOOL_COMMIT}"
fetch_component dtc "$DTC_REPO" "$DTC_COMMIT"
make -C "${CACHE_DIR}/src/dtc" -j"$(nproc)" CC="${CROSS_COMPILE}gcc" AR="${CROSS_COMPILE}ar" \
  NO_PYTHON=1 EXTRA_CFLAGS=-Wno-error libfdt
fetch_component kvmtool "$KVMTOOL_REPO" "$KVMTOOL_COMMIT"
make -C "${CACHE_DIR}/src/kvmtool" -j"$(nproc)" ARCH=arm64 CROSS_COMPILE="$CROSS_COMPILE" \
  LIBFDT_DIR="${CACHE_DIR}/src/dtc/libfdt" WERROR=0 lkvm-static
install -D "${CACHE_DIR}/src/kvmtool/lkvm-static" "${CACHE_DIR}/out/lkvm"
file "${CACHE_DIR}/out/lkvm" | grep -q 'statically linked' || die "lkvm is not statically linked"
component_done kvmtool "$stamp"
