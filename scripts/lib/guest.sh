#!/usr/bin/env bash
# Shared staging for the VM-style families (tdx, sev, cca): the payload goes
# into an initramfs next to a static busybox, the teesta guest tool and a
# generated /init.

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

# has_guest_payload: false for a build without a payload, whose image only
# runs the guest tool.
has_guest_payload() {
  [[ -n "${PAYLOAD_SOURCE:-}" ]]
}

# stage_payload ROOTFS: copy the payload into ROOTFS and record it as an input.
stage_payload() {
  local rootfs="$1" container image_id
  if ! has_guest_payload && [[ -n "${GUEST_TOOL:-}" ]]; then
    mkdir -p "$rootfs"
    log "no payload: the image only runs the guest tool"
    return 0
  fi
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
        print(f"[images] ERROR: kernel module {name} is not installed under {root}; rebuild the builder image of this family", file=sys.stderr)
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
      die "kernel module ${module} is not installed under ${modules_dir}; rebuild the builder image of this family"
    printf '%s\t%s\n' "$module" "$file"
  done
}

# install_guest_attestation ROOTFS: the teesta guest tool as /teesta/teesta
# and the kernel modules of the TEE guest interface (GUEST_MODULES, in load
# order) under /lib/modules/teesta. Does nothing without GUEST_TOOL.
install_guest_attestation() {
  local rootfs="$1" tool="${GUEST_TOOL:-}" modules_dir module file destination
  [[ -n "$tool" ]] || return 0
  [[ -f "$tool" ]] || die "guest tool not found: ${tool}"
  [[ "$(head -c 4 "$tool" | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]] || die "guest tool ${tool} is not an ELF executable"
  check_guest_binary "$tool"
  install -D -m 0755 "$tool" "${rootfs}/teesta/teesta"
  record_input guest-tool binary "${GUEST_TOOL_REF:-teesta}" "sha256:$(sha256_file "$tool")"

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

# install_guest_base ROOTFS [INIT_SNIPPET]: busybox, the guest tool, mount
# points and /init.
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
  install_guest_attestation "$rootfs"

  load_extension_directories
  for extension in "${EXTENSION_DIRECTORIES[@]}"; do
    if [[ -d "${extension}/rootfs" ]]; then
      cp -a "${extension}/rootfs/." "$rootfs/"
    fi
  done

  {
    printf '%s\n' '#!/bin/busybox sh' \
      '# PID 1 of the guest: mount the pseudo filesystems, answer an evidence' \
      '# request, run the payload and power off when it exits. Generated by the' \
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
        printf 'error="$(/bin/busybox insmod /lib/modules/teesta/%s 2>&1)" || echo "tee-guest: %s not loaded: ${error##*: }"\n' "$module" "$module"
      done < "${rootfs}/lib/modules/teesta/modules.list"
    fi
    [[ -z "$snippet" ]] || cat "$snippet"
    for extension in "${EXTENSION_DIRECTORIES[@]}"; do
      [[ ! -f "${extension}/init.sh" ]] || cat "${extension}/init.sh"
    done
    if [[ -x "${rootfs}/teesta/teesta" ]]; then
      # With a request disk attached, the tool prints one evidence document on
      # the console. A failure is reported and does not stop the payload: the
      # image is checked by whoever reads the evidence, not by the guest.
      # REQUEST_WAIT gives the storage drivers that /init loaded as modules
      # time to find the request disk.
      [[ -z "${REQUEST_WAIT:-}" || "$REQUEST_WAIT" =~ ^[0-9]+s$ ]] ||
        die "request_wait must be a number of seconds such as 10s, got: ${REQUEST_WAIT}"
      printf '%s\n' "/teesta/teesta attest evidence --request auto${REQUEST_WAIT:+ --wait ${REQUEST_WAIT}} || echo \"tee-guest: evidence collection failed with \$?\""
    fi
    if has_guest_payload; then
      printf 'echo "tee-guest: starting %s"\n' "$PAYLOAD_ENTRYPOINT"
      printf '%s\n' "${PAYLOAD_ENTRYPOINT}${PAYLOAD_ARGS:+ $PAYLOAD_ARGS}"
      printf '%s\n' 'echo "tee-guest: payload exited with $?"'
    else
      printf '%s\n' 'echo "tee-guest: no payload"'
    fi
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
