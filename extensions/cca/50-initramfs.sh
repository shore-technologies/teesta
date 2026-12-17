#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"
# shellcheck source=scripts/lib/guest.sh
source "${script_dir}/../../scripts/lib/guest.sh"

out="${CACHE_DIR}/out"
for file in flash.bin Image lkvm; do
  [[ -s "${out}/${file}" ]] || die "CCA component was not built: ${out}/${file}"
done

build_initrd "${PIPELINE_TMP}/realm" "${OUTPUT_DIR}/realm-initrd.cpio.gz"
printf '%s' "$REALM_CMDLINE" > "${OUTPUT_DIR}/realm-cmdline.txt"

# Host initramfs: busybox, lkvm, the realm's kernel, initramfs and command line.
host="${PIPELINE_TMP}/host"
for directory in bin sbin usr/bin usr/sbin proc sys dev tmp etc run realm; do
  mkdir -p "${host}/${directory}"
done
install -m 0755 "$GUEST_BUSYBOX" "${host}/bin/busybox"
for applet in "${guest_applets[@]}"; do
  ln -s busybox "${host}/bin/${applet}"
done
install -m 0755 "${out}/lkvm" "${host}/bin/lkvm"
install -m 0644 "${out}/Image" "${host}/realm/Image"
install -m 0644 "${OUTPUT_DIR}/realm-initrd.cpio.gz" "${host}/realm/initrd.cpio.gz"
install -m 0644 "${OUTPUT_DIR}/realm-cmdline.txt" "${host}/realm/cmdline"
install -m 0755 "${script_dir}/host-init.sh" "${host}/init"
build_initrd "$host" "${OUTPUT_DIR}/host-initrd.cpio.gz"
record_tool cpio "$(cpio --version | head -n 1)"

install -m 0644 "${out}/flash.bin" "${OUTPUT_DIR}/flash.bin"
install -m 0644 "${out}/Image" "${OUTPUT_DIR}/Image"
install -m 0755 "${script_dir}/emu/run-emu.sh" "${OUTPUT_DIR}/run-emu.sh"
