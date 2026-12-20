#!/usr/bin/env bash
# Shared staging for the VM-style targets (tdx, sev-snp, cca): the payload goes
# into an initramfs next to a static busybox, the kernel modules of the TEE
# guest interface and a generated /init.

guest_applets=(
  sh mount umount mkdir cat echo sleep ip ifconfig route ls ln mknod dmesg poweroff reboot sync
  hexdump head dd udhcpc kill ps grep sed tee date env uname free base64 od wc rmdir ping insmod
)

# ELF e_machine of the guest architecture (x86_64: 62, aarch64: 183).
guest_elf_machine() {
  case "${GUEST_ARCH:-x86_64}" in
    x86_64) printf '62\n' ;;
    aarch64) printf '183\n' ;;
    *) die "unsupported GUEST_ARCH: ${GUEST_ARCH}" ;;
  esac
}

check_guest_binary() {
  local file="$1" machine
  [[ "$(head -c 4 "$file" | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]] || return 0
  machine="$(od -An -tu2 -j18 -N2 "$file" | tr -d ' \n')"
  [[ "$machine" == "$(guest_elf_machine)" ]] ||
    die "payload binary ${file##*/} is not built for ${GUEST_ARCH:-x86_64} (ELF machine ${machine})"
}

# stage_payload ROOTFS: copy the payload into ROOTFS and record it as an input.
stage_payload() {
  local rootfs="$1" container image_id
  require_value PAYLOAD_KIND
  [[ -n "${PAYLOAD_SOURCE:-}" ]] || die "payload_source is not set; pass PAYLOAD=<dir|image|binary>"
  require_value PAYLOAD_ENTRYPOINT
  [[ "$PAYLOAD_ENTRYPOINT" == /* ]] || die "PAYLOAD_ENTRYPOINT must be an absolute guest path: ${PAYLOAD_ENTRYPOINT}"
  mkdir -p "$rootfs"
  case "$PAYLOAD_KIND" in
    dir)
      [[ -d "$PAYLOAD_SOURCE" ]] || die "payload directory not found: ${PAYLOAD_SOURCE}"
      mkdir -p "${rootfs}/payload"
      cp -R "${PAYLOAD_SOURCE}/." "${rootfs}/payload/"
      record_input payload dir "${PAYLOAD_REF:-payload}" "sha256:$(sha256_tree "$PAYLOAD_SOURCE")"
      ;;
    binary)
      [[ -f "$PAYLOAD_SOURCE" ]] || die "payload binary not found: ${PAYLOAD_SOURCE}"
      [[ -x "$PAYLOAD_SOURCE" ]] || die "payload binary is not executable: ${PAYLOAD_SOURCE}"
      [[ "$PAYLOAD_ENTRYPOINT" == /payload/run ]] ||
        die "a binary payload is installed as /payload/run; PAYLOAD_ENTRYPOINT cannot be ${PAYLOAD_ENTRYPOINT}"
      install -D -m 0755 "$PAYLOAD_SOURCE" "${rootfs}/payload/run"
      record_input payload binary "${PAYLOAD_REF:-payload}" "sha256:$(sha256_file "$PAYLOAD_SOURCE")"
      ;;
    image)
      require_command docker
      require_command tar
      [[ "$PAYLOAD_ENTRYPOINT" != /payload/run ]] ||
        die "an image payload needs PAYLOAD_ENTRYPOINT (the command to run inside the image)"
      image_id="$(docker image inspect --format '{{.Id}}' "$PAYLOAD_SOURCE" 2>/dev/null)" ||
        die "payload image not found in the Docker daemon: ${PAYLOAD_SOURCE}"
      container="$(docker create "$PAYLOAD_SOURCE" /nonexistent)"
      docker export "$container" | tar -xf - -C "$rootfs" --exclude='dev/*' --exclude='proc/*' --exclude='sys/*' ||
        { docker rm -f "$container" >/dev/null; die "could not export payload image ${PAYLOAD_SOURCE}"; }
      docker rm -f "$container" >/dev/null
      rm -f -- "${rootfs}/.dockerenv"
      record_input payload image "$PAYLOAD_SOURCE" "$image_id"
      ;;
    *) die "PAYLOAD_KIND must be dir, image or binary, got: ${PAYLOAD_KIND}" ;;
  esac
  [[ -f "${rootfs}${PAYLOAD_ENTRYPOINT}" && -x "${rootfs}${PAYLOAD_ENTRYPOINT}" ]] ||
    die "payload entrypoint ${PAYLOAD_ENTRYPOINT} is missing or not executable in the payload"
  check_guest_binary "${rootfs}${PAYLOAD_ENTRYPOINT}"
}

# guest_modules_dir: the module tree of the guest kernel (GUEST_MODULES_DIR,
# or /lib/modules/<version> for a kernel named vmlinuz-<version>).
guest_modules_dir() {
  local kernel
  if [[ -n "${GUEST_MODULES_DIR:-}" ]]; then
    printf '%s\n' "$GUEST_MODULES_DIR"
    return 0
  fi
  kernel="$(resolve_guest_kernel)"
  [[ "${kernel##*/}" == vmlinuz-* ]] ||
    die "cannot tell the module directory of ${kernel}; set guest_modules_dir, or guest_modules to an empty value"
  printf '/lib/modules/%s\n' "${kernel##*/vmlinuz-}"
}

# guest_module_files MODULES_DIR MODULE...: one line "name<TAB>file" for each
# module and, where the module tree has a modules.dep, for each module that it
# depends on, in load order.
guest_module_files() {
  local modules_dir="$1" module file
  shift
  if [[ -f "${modules_dir}/modules.dep" ]]; then
    require_command python3
    python3 - "$modules_dir" "$@" <<'PYEOF' || exit 1
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
dependencies = {}
for line in (root / "modules.dep").read_text().splitlines():
    module, _, needed = line.partition(":")
    dependencies[module] = needed.split()
by_name = {pathlib.PurePath(module).name.split(".ko")[0]: module for module in dependencies}
order = []


def visit(module):
    # modules.dep lists what a module needs with the innermost dependency last.
    for needed in reversed(dependencies.get(module, [])):
        visit(needed)
    if module not in order:
        order.append(module)


for name in sys.argv[2:]:
    if name not in by_name:
        print(f"[images] ERROR: kernel module {name} is not installed under {root}; rebuild the builder image for this target", file=sys.stderr)
        raise SystemExit(1)
    visit(by_name[name])
for module in order:
    print(pathlib.PurePath(module).name.split(".ko")[0], root / module, sep="\t")
PYEOF
    return 0
  fi
  for module in "$@"; do
    file="$(find "$modules_dir" -type f \( -name "${module}.ko" -o -name "${module}.ko.zst" -o -name "${module}.ko.xz" -o -name "${module}.ko.gz" \) | LC_ALL=C sort | head -n 1)"
    [[ -n "$file" ]] ||
      die "kernel module ${module} is not installed under ${modules_dir}; rebuild the builder image for this target"
    printf '%s\t%s\n' "$module" "$file"
  done
}

# install_guest_modules ROOTFS: the kernel modules of the TEE guest interface
# (GUEST_MODULES, in load order) under /lib/modules/teesta. They are in the
# image so that the payload can use that interface; /init loads them.
install_guest_modules() {
  local rootfs="$1" modules_dir module file destination
  [[ -n "${GUEST_MODULES:-}" ]] || return 0
  modules_dir="$(guest_modules_dir)"
  [[ -d "$modules_dir" ]] || die "guest kernel modules not found: ${modules_dir}"
  mkdir -p "${rootfs}/lib/modules/teesta"
  : > "${rootfs}/lib/modules/teesta/modules.list"
  for module in ${GUEST_MODULES//,/ }; do
    [[ "$module" =~ ^[A-Za-z0-9_-]+$ ]] || die "invalid kernel module name in guest_modules: ${module}"
  done
  # shellcheck disable=SC2086 # the names were checked above
  guest_module_files "$modules_dir" ${GUEST_MODULES//,/ } > "${PIPELINE_TMP}/guest-modules.tsv"
  while IFS=$'\t' read -r module file; do
    destination="${rootfs}/lib/modules/teesta/${module}.ko"
    case "$file" in
      *.ko) cp "$file" "$destination" ;;
      *.zst) require_command zstd; zstd -d -q -c "$file" > "$destination" ;;
      *.xz) require_command xz; xz -d -c "$file" > "$destination" ;;
      *.gz) gzip -d -c "$file" > "$destination" ;;
    esac
    chmod 0644 "$destination"
    printf '%s.ko\n' "$module" >> "${rootfs}/lib/modules/teesta/modules.list"
    record_input "module-${module}" file "${file#"${modules_dir%/*}/"}" "sha256:$(sha256_file "$destination")"
  done < "${PIPELINE_TMP}/guest-modules.tsv"
}

# install_guest_base ROOTFS [INIT_SNIPPET]: busybox, the kernel modules,
# mount points and /init.
install_guest_base() {
  local rootfs="$1" snippet="${2:-}" busybox="${GUEST_BUSYBOX:-/bin/busybox}" applet directory extension
  [[ -f "$busybox" ]] || die "static busybox for the guest not found: ${busybox}"
  check_guest_binary "$busybox"
  for directory in bin sbin usr/bin usr/sbin proc sys dev tmp etc run; do
    mkdir -p "${rootfs}/${directory}"
  done
  [[ -e "${rootfs}/bin/busybox" ]] || install -m 0755 "$busybox" "${rootfs}/bin/busybox"
  for applet in "${guest_applets[@]}"; do
    [[ -e "${rootfs}/bin/${applet}" || -L "${rootfs}/bin/${applet}" ]] || ln -s busybox "${rootfs}/bin/${applet}"
  done
  record_input busybox binary "${busybox##*/}" "sha256:$(sha256_file "$busybox")"
  install_guest_modules "$rootfs"

  load_extension_directories
  for extension in "${EXTENSION_DIRECTORIES[@]}"; do
    if [[ -d "${extension}/rootfs" ]]; then
      cp -a "${extension}/rootfs/." "$rootfs/"
    fi
  done

  {
    printf '%s\n' '#!/bin/busybox sh' \
      '# PID 1 of the guest: mount the pseudo filesystems, load the kernel' \
      '# modules, run the payload and power off when it exits. Generated by the' \
      '# image pipeline; it is part of the initramfs and therefore of the launch' \
      '# measurement.' \
      'export PATH=/bin:/sbin:/usr/bin:/usr/sbin' \
      '/bin/busybox mount -t proc proc /proc' \
      '/bin/busybox mount -t sysfs sysfs /sys' \
      '/bin/busybox mount -t devtmpfs devtmpfs /dev' \
      'exec </dev/console >/dev/console 2>&1' \
      '/bin/busybox mount -t tmpfs tmpfs /tmp' \
      '/bin/busybox mount -t tmpfs tmpfs /run' \
      '/bin/busybox mount -t configfs configfs /sys/kernel/config 2>/dev/null' \
      '/bin/busybox ip link set lo up'
    if [[ -f "${rootfs}/lib/modules/teesta/modules.list" ]]; then
      while IFS= read -r module; do
        # A module whose device this machine does not have is not loaded;
        # the console names it and the reason in one line.
        # shellcheck disable=SC2016 # the string is emitted as a runtime command in /init
        printf 'error="$(/bin/busybox insmod /lib/modules/teesta/%s 2>&1)" || echo "tee-guest: %s not loaded: ${error##*: }"\n' "$module" "$module"
      done < "${rootfs}/lib/modules/teesta/modules.list"
    fi
    [[ -z "$snippet" ]] || cat "$snippet"
    for extension in "${EXTENSION_DIRECTORIES[@]}"; do
      [[ ! -f "${extension}/init.sh" ]] || cat "${extension}/init.sh"
    done
    printf 'echo "tee-guest: starting %s"\n' "$PAYLOAD_ENTRYPOINT"
    printf '%s\n' "${PAYLOAD_ENTRYPOINT}${PAYLOAD_ARGS:+ $PAYLOAD_ARGS}"
    printf '%s\n' 'echo "tee-guest: payload exited with $?"'
    printf '%s\n' '/bin/busybox sync' \
      '/bin/busybox poweroff -f'
  } > "${rootfs}/init"
  chmod 0755 "${rootfs}/init"
}

# build_initrd ROOTFS OUTPUT: a reproducible gzip-compressed newc archive.
build_initrd() {
  local rootfs="$1" output="$2"
  require_command cpio
  require_command gzip
  find "$rootfs" -exec touch -h -d "@${SOURCE_DATE_EPOCH:-0}" {} +
  (cd "$rootfs" && find . | LC_ALL=C sort | cpio -o -H newc --quiet --reproducible -R 0:0) | gzip -9 -n > "$output"
}

# resolve_guest_kernel: print the kernel image to boot (GUEST_KERNEL, or the
# newest /boot/vmlinuz-* of the builder image).
resolve_guest_kernel() {
  local kernel="${GUEST_KERNEL:-}" candidates
  if [[ -z "$kernel" ]]; then
    shopt -s nullglob
    candidates=(/boot/vmlinuz-*)
    shopt -u nullglob
    ((${#candidates[@]} > 0)) || die "no guest kernel: set GUEST_KERNEL or install a kernel image in the builder"
    kernel="$(printf '%s\n' "${candidates[@]}" | LC_ALL=C sort -V | tail -n 1)"
  fi
  [[ -f "$kernel" ]] || die "guest kernel not found: ${kernel}"
  printf '%s\n' "$kernel"
}

# build_guest_image OUTPUT_DIR ROOTFS: vmlinuz, initrd.cpio.gz and cmdline.txt,
# plus guest.efi (a unified kernel image) when IMAGE_FORMAT=uki.
build_guest_image() {
  local output="$1" rootfs="$2" kernel uki_args=()
  IMAGE_FORMAT="${IMAGE_FORMAT:-direct}"
  case "$IMAGE_FORMAT" in
    direct | uki) ;;
    *) die "IMAGE_FORMAT must be direct or uki, got: ${IMAGE_FORMAT}" ;;
  esac
  kernel="$(resolve_guest_kernel)"
  mkdir -p "$output"
  cp "$kernel" "${output}/vmlinuz"
  chmod 0644 "${output}/vmlinuz"
  record_input kernel file "${kernel##*/}" "sha256:$(sha256_file "$kernel")"
  build_initrd "$rootfs" "${output}/initrd.cpio.gz"
  record_tool cpio "$(cpio --version | head -n 1)"
  printf '%s' "${KERNEL_CMDLINE:-console=ttyS0 rdinit=/init}" > "${output}/cmdline.txt"

  if [[ "$IMAGE_FORMAT" == "uki" ]]; then
    require_command ukify
    [[ -z "${EFI_STUB:-}" ]] || uki_args+=(--stub "$EFI_STUB")
    [[ -z "${GUEST_UNAME:-}" ]] || uki_args+=(--uname "$GUEST_UNAME")
    ukify build --linux "${output}/vmlinuz" --initrd "${output}/initrd.cpio.gz" \
      --cmdline "@${output}/cmdline.txt" --os-release "NAME=tee-guest" \
      "${uki_args[@]}" --output "${output}/guest.efi"
    record_tool ukify "$(ukify --version 2>/dev/null | head -n 1)"
  fi
}

# install_qemu_runner MODE MEMORY_MIB VCPUS: run-qemu.sh of the qemu profile
# in OUTPUT_DIR, which boots the output under QEMU outside a TEE. MODE is
# kernel (vmlinuz and initrd.cpio.gz with the command line of cmdline.txt) or
# disk (disk.raw through firmware.fd). The values of the build are written
# into the script, so that it reads no record of the output. The script and
# the files that it boots are artifacts of the target: the package stage
# records them, and the script checks the files against SHA256SUMS.
install_qemu_runner() {
  local mode="$1" memory="$2" vcpus="$3" template line file value quote="'" escaped="'\\''"
  local -A values=()
  template="${TEESTA_SCRIPTS_DIR:-/opt/images/scripts}/qemu/run-qemu.sh"
  [[ -f "$template" ]] || die "the template of run-qemu.sh was not found: ${template}"
  [[ "$memory" =~ ^[1-9][0-9]*$ ]] || die "the memory of run-qemu.sh must be a number of MiB, got: ${memory}"
  [[ "$vcpus" =~ ^[1-9][0-9]*$ ]] || die "the vCPUs of run-qemu.sh must be a positive number, got: ${vcpus}"
  values=([TARGET]="$TARGET" [MODE]="$mode" [MEMORY_MIB]="$memory" [VCPUS]="$vcpus"
    [KERNEL]="" [INITRD]="" [CMDLINE]="" [DISK]="" [FIRMWARE]="")
  case "$mode" in
    kernel)
      values[KERNEL]=vmlinuz
      values[INITRD]=initrd.cpio.gz
      [[ -f "${OUTPUT_DIR}/cmdline.txt" ]] || die "run-qemu.sh needs the kernel command line, and the build wrote no cmdline.txt"
      values[CMDLINE]="$(<"${OUTPUT_DIR}/cmdline.txt")"
      ;;
    disk)
      values[DISK]=disk.raw
      values[FIRMWARE]=firmware.fd
      ;;
    *) die "the mode of run-qemu.sh must be kernel or disk, got: ${mode}" ;;
  esac
  for file in run-qemu.sh "${values[KERNEL]}" "${values[INITRD]}" "${values[DISK]}" "${values[FIRMWARE]}"; do
    [[ -n "$file" ]] || continue
    [[ ",${ARTIFACT_NAMES}," == *",${file},"* ]] || die "the qemu profile needs the ${file} artifact"
    [[ "$file" == run-qemu.sh || -f "${OUTPUT_DIR}/${file}" ]] || die "run-qemu.sh boots ${file}, which the build did not write"
  done
  while IFS= read -r line; do
    if [[ "$line" =~ ^([a-z_]+)=@([A-Z_]+)@$ ]]; then
      [[ -n "${values[${BASH_REMATCH[2]}]+set}" ]] || die "run-qemu.sh asks for a value that the build does not have: ${BASH_REMATCH[2]}"
      # One word of the script, in single quotes.
      value="${values[${BASH_REMATCH[2]}]}"
      value=${value//"$quote"/"$escaped"}
      line="${BASH_REMATCH[1]}='${value}'"
    fi
    printf '%s\n' "$line"
  done < "$template" > "${OUTPUT_DIR}/run-qemu.sh"
  chmod 0755 "${OUTPUT_DIR}/run-qemu.sh"
}
