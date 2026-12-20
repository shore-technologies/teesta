#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/scripts/lib/common.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/common.sh"
# shellcheck source=images/scripts/lib/guest.sh
source "${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/lib/guest.sh"

out="${CACHE_DIR}/out"
config="${PIPELINE_TMP}/optee-config.json"
for file in flash.bin Image optee-client/usr/sbin/tee-supplicant; do
  [[ -s "${out}/${file}" ]] || die "OP-TEE component was not built: ${out}/${file}"
done

# The root of the normal world: tee-supplicant, the programs of the project
# and its trusted applications, which tee-supplicant hands to OP-TEE OS.
rootfs="${PIPELINE_TMP}/rootfs"
mkdir -p "${rootfs}/usr/sbin" "${rootfs}/usr/bin" "${rootfs}/lib/optee_armtz"
install -m 0755 "${out}/optee-client/usr/sbin/tee-supplicant" "${rootfs}/usr/sbin/tee-supplicant"
shopt -s nullglob
for program in "${PIPELINE_TMP}/programs"/*; do
  install -m 0755 "$program" "${rootfs}/usr/bin/$(basename "$program")"
done
shopt -u nullglob
while IFS=$'\t' read -r uuid _; do
  install -m 0444 "${OUTPUT_DIR}/${uuid}.ta" "${rootfs}/lib/optee_armtz/${uuid}.ta"
done < "${PIPELINE_TMP}/tas.tsv"

# install_library NAME: a shared library that a program of the image needs,
# from the client library of this build or from the C library of the cross
# toolchain, and the libraries that it needs in turn.
install_library() {
  local name="$1" source
  [[ ! -e "${rootfs}/lib/${name}" ]] || return 0
  source="${out}/optee-client/usr/lib/${name}"
  [[ -e "$source" ]] || source="$("${CROSS_COMPILE}gcc" -print-file-name="$name")"
  [[ "$source" == /* && -f "$source" ]] || die "the shared library ${name} is not in the client library or the toolchain"
  install -m 0755 "$(readlink -f "$source")" "${rootfs}/lib/${name}"
  install_needed "${rootfs}/lib/${name}"
}

# install_needed FILE: the interpreter and the shared libraries of an ELF file.
install_needed() {
  local file="$1" interpreter name
  interpreter="$("${CROSS_COMPILE}readelf" -l "$file" 2>/dev/null | sed -n 's/.*Requesting program interpreter: \(.*\)\]$/\1/p')"
  if [[ -n "$interpreter" && ! -e "${rootfs}${interpreter}" ]]; then
    name="$("${CROSS_COMPILE}gcc" -print-file-name="$(basename "$interpreter")")"
    [[ "$name" == /* && -f "$name" ]] || die "the toolchain has no ${interpreter}, which $(basename "$file") asks for"
    install -D -m 0755 "$(readlink -f "$name")" "${rootfs}${interpreter}"
  fi
  while IFS= read -r name; do
    install_library "$name"
  done < <("${CROSS_COMPILE}readelf" -d "$file" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p')
}

for file in "${rootfs}/usr/sbin"/* "${rootfs}/usr/bin"/*; do
  [[ -f "$file" ]] || continue
  check_guest_binary "$file"
  install_needed "$file"
done

# /init of the shared guest base: it starts tee-supplicant, runs the start
# command of the project as its payload and powers off. The rootfs/ and
# init.sh hooks of add-on extensions apply.
PAYLOAD_ENTRYPOINT="$(python3 "${script_dir}/config.py" get "$config" start)"
PAYLOAD_ARGS=""
export PAYLOAD_ENTRYPOINT PAYLOAD_ARGS
install_guest_base "$rootfs" "${script_dir}/optee.init"
read -r command _ <<< "$PAYLOAD_ENTRYPOINT"
candidates=("$command")
[[ "$command" == /* ]] || candidates=("/bin/${command}" "/sbin/${command}" "/usr/bin/${command}" "/usr/sbin/${command}")
found=0
for candidate in "${candidates[@]}"; do
  if [[ -x "${rootfs}${candidate}" || -L "${rootfs}${candidate}" ]]; then
    found=1
  fi
done
[[ "$found" == 1 ]] ||
  die "start in ${OPTEE_CONFIG} runs ${command}, which is not a program of the image: name a program that a directory of host builds, or a command of BusyBox"

build_initrd "$rootfs" "${OUTPUT_DIR}/initrd.cpio.gz"
record_tool cpio "$(cpio --version | head -n 1)"
printf '%s' "$KERNEL_CMDLINE" > "${OUTPUT_DIR}/cmdline.txt"
install -m 0644 "${out}/flash.bin" "${OUTPUT_DIR}/flash.bin"
install -m 0644 "${out}/Image" "${OUTPUT_DIR}/Image"
