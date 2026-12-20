#!/usr/bin/env bash
# Boot the image of this directory under QEMU, outside a TEE. BOOT TEST ONLY:
# nothing is measured and the guest has no evidence to show. The boot tells
# that the image starts the payload and powers off. QEMU is never asked for a
# confidential guest (SEV-SNP, TDX), also on a host that offers one.
#
# The build writes one of two modes into the script:
#
#   kernel  the kernel and the initramfs with the kernel command line of the
#           build; the firmware of the output is not booted
#   disk    the disk through the firmware of the output, both read-only, with
#           a software TPM 2.0 when swtpm is installed
#
# The build installs this script in the output directory and writes its
# values into it. It needs bash and qemu-system-x86_64 (QEMU >= 2.9, the
# first with -accel and -cpu max; the software TPM needs QEMU >= 2.11), and
# boots the files beside it after it has checked them against SHA256SUMS,
# where sha256sum is installed.
#
#   run-qemu.sh [--memory MIB] [--timeout SECONDS] [--qemu PATH] [-- QEMU arguments]
#
# Exit status: 0 the guest powered off; 1 a file does not match SHA256SUMS,
# QEMU is missing or too old, or the timeout passed; 2 usage.
set -euo pipefail

# The values of the build: the stage that installs the script writes them.
target=@TARGET@
mode=@MODE@
memory=@MEMORY_MIB@
vcpus=@VCPUS@
kernel=@KERNEL@
initrd=@INITRD@
cmdline=@CMDLINE@
disk=@DISK@
firmware=@FIRMWARE@

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
qemu="qemu-system-x86_64"
timeout=0
qemu_args=()
qemu_version=(0 0)
guest_pid=""
tpm_pid=""
tpm_dir=""

log() {
  printf '%s: %s\n' "$target" "$*" >&2
}

fail() {
  log "$*"
  exit 1
}

usage() {
  cat <<EOF
Usage: run-qemu.sh [--memory MIB] [--timeout SECONDS] [--qemu PATH] [-- QEMU arguments]

Boots the ${target} image of this directory under QEMU, outside a TEE.
This is a boot test: nothing is measured, and the guest has no evidence to
show. QEMU is never asked for a confidential guest, also on a host that
offers one.

EOF
  case "$mode" in
    kernel)
      cat <<EOF
Boots ${kernel} and ${initrd} with the kernel command line of the build.
The firmware of the output is not booted.
EOF
      ;;
    disk)
      cat <<EOF
Boots ${disk} through ${firmware}; neither file is written to. A software
TPM 2.0 is attached when swtpm is installed and QEMU is 2.11 or later: its
state is new for every boot and is removed afterwards, and its PCRs are
those of this boot under QEMU.
EOF
      ;;
  esac
  cat <<EOF

  --memory MIB       memory of the guest; the default is ${memory}
  --timeout SECONDS  stop QEMU when the guest has not powered off in time;
                     the default 0 waits without a limit
  --qemu PATH        the qemu-system-x86_64 to run (QEMU 2.9 or later); the
                     default is the one on the PATH
  -- ARGUMENTS       further arguments for QEMU
  -h, --help         this text

The guest has ${vcpus} vCPU and no network device. It runs with KVM when
/dev/kvm is usable and with TCG otherwise. Its console is the standard
output. The guest is not restarted: a reset ends QEMU as a power-off does.

Exit status: 0 the guest powered off; 1 a file does not match SHA256SUMS,
QEMU is missing or too old, or the timeout passed; 2 usage.
EOF
}

usage_error() {
  log "$*"
  usage >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --memory)
      [[ "${2:-}" =~ ^[1-9][0-9]*$ ]] || usage_error "--memory takes a number of MiB"
      memory="$2"
      shift 2
      ;;
    --timeout)
      [[ "${2:-}" =~ ^(0|[1-9][0-9]*)$ ]] || usage_error "--timeout takes a number of seconds"
      timeout="$2"
      shift 2
      ;;
    --qemu)
      [[ -n "${2:-}" ]] || usage_error "--qemu takes the path of a QEMU binary"
      qemu="$2"
      shift 2
      ;;
    --) shift; qemu_args=("$@"); break ;;
    -h | --help) usage; exit 0 ;;
    *) usage_error "unknown option: ${1}" ;;
  esac
done

printf 'Booting %s under QEMU, outside a TEE: nothing is measured\n' "$target"

# check_files NAME...: the files that the script boots are those of the build.
check_files() {
  local name digest file expected actual
  if ! command -v sha256sum >/dev/null 2>&1; then
    log "sha256sum is not installed: the files are not checked against SHA256SUMS"
    return 0
  fi
  [[ -r "${here}/SHA256SUMS" ]] || fail "no SHA256SUMS beside the script: ${here}"
  for name in "$@"; do
    expected=""
    while read -r digest file; do
      [[ "${file#\*}" != "$name" ]] || expected="$digest"
    done < "${here}/SHA256SUMS"
    [[ -n "$expected" ]] || fail "${name} is not listed in SHA256SUMS"
    read -r actual _ < <(sha256sum "${here}/${name}") || true
    [[ "$actual" == "$expected" ]] || fail "${name} does not match SHA256SUMS"
  done
}

# qemu_at_least MAJOR MINOR: the version that check_qemu read is not older.
qemu_at_least() {
  ((qemu_version[0] > $1 || (qemu_version[0] == $1 && qemu_version[1] >= $2)))
}

# check_qemu MAJOR MINOR: QEMU is installed and not older than this version.
check_qemu() {
  local line="" version='version ([0-9]+)\.([0-9]+)'
  command -v "$qemu" >/dev/null 2>&1 ||
    fail "${qemu} not found: install QEMU ${1}.${2} or later, or name one with --qemu"
  read -r line < <("$qemu" --version 2>/dev/null) || true
  [[ "$line" =~ $version ]] || fail "${qemu} does not state its version"
  qemu_version=("${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}")
  qemu_at_least "$1" "$2" ||
    fail "${qemu} is QEMU ${qemu_version[0]}.${qemu_version[1]}: the boot needs ${1}.${2} or later"
}

# option_path PATH: a path as the value of a QEMU option, where a comma ends
# a value unless it is doubled.
option_path() {
  printf '%s' "${1//,/,,}"
}

stop_guest() {
  # QEMU ends before the software TPM that it is connected to.
  if [[ -n "$guest_pid" ]]; then
    kill "$guest_pid" 2>/dev/null || true
    wait "$guest_pid" 2>/dev/null || true
  fi
  [[ -z "$tpm_pid" ]] || kill "$tpm_pid" 2>/dev/null || true
  wait 2>/dev/null || true
  [[ -z "$tpm_dir" ]] || rm -rf -- "$tpm_dir"
}
trap stop_guest EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# start_tpm: a software TPM 2.0 whose state lives until the script ends.
start_tpm() {
  local waited=0
  tpm_dir="$(mktemp -d "${TMPDIR:-/tmp}/run-qemu-tpm.XXXXXX")" ||
    fail "could not make a directory for the state of the software TPM"
  swtpm socket --tpm2 --terminate --tpmstate "dir=${tpm_dir}" \
    --ctrl "type=unixio,path=${tpm_dir}/swtpm.sock" < /dev/null > /dev/null &
  tpm_pid=$!
  until [[ -S "${tpm_dir}/swtpm.sock" ]]; do
    kill -0 "$tpm_pid" 2>/dev/null || fail "swtpm did not start"
    ((waited < 50)) || fail "swtpm did not open its socket"
    waited=$((waited + 1))
    sleep 0.1
  done
}

# boot COMMAND...: runs QEMU until the guest powers off or the timeout passes.
boot() {
  local status=0 deadline
  "$@" <&0 &
  guest_pid=$!
  if [[ "$timeout" != 0 ]]; then
    deadline=$((SECONDS + timeout))
    while kill -0 "$guest_pid" 2>/dev/null; do
      ((SECONDS < deadline)) || fail "the guest did not power off within ${timeout} seconds"
      sleep 0.2
    done
  fi
  wait "$guest_pid" || status=$?
  guest_pid=""
  [[ "$status" == 0 ]] || fail "QEMU ended with status ${status}"
}

case "$mode" in
  kernel) files=("$kernel" "$initrd") ;;
  disk) files=("$disk" "$firmware") ;;
  *) fail "the build wrote no boot mode into this script" ;;
esac
for file in "${files[@]}"; do
  [[ -r "${here}/${file}" ]] || fail "missing ${here}/${file}"
done
check_files "${files[@]}"
check_qemu 2 9

# Plain KVM or TCG only: no confidential-guest object and no accelerator of
# a TEE is ever named here.
accel=tcg
accelerator="TCG, /dev/kvm is not usable"
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  accel=kvm
  accelerator=KVM
fi

boot_args=()
case "$mode" in
  kernel)
    boot_args=(-kernel "${here}/${kernel}" -initrd "${here}/${initrd}" -append "$cmdline")
    log "booting ${kernel} and ${initrd} (${memory} MiB, ${vcpus} vCPU, ${accelerator})"
    ;;
  disk)
    boot_args=(
      -drive "if=pflash,unit=0,format=raw,readonly=on,file=$(option_path "${here}/${firmware}")"
      -drive "if=none,id=disk0,format=raw,readonly=on,file=$(option_path "${here}/${disk}")"
      -device "virtio-blk-pci,drive=disk0,bootindex=0"
    )
    if ! command -v swtpm >/dev/null 2>&1; then
      log "swtpm is not installed: booting without a TPM"
    elif ! qemu_at_least 2 11; then
      log "${qemu} is QEMU ${qemu_version[0]}.${qemu_version[1]}, older than 2.11: booting without a TPM"
    else
      start_tpm
      boot_args+=(
        -chardev "socket,id=chrtpm,path=$(option_path "${tpm_dir}/swtpm.sock")"
        -tpmdev "emulator,id=tpm0,chardev=chrtpm"
        -device "tpm-tis,tpmdev=tpm0"
      )
      log "a software TPM 2.0 (swtpm) is attached: its PCRs are those of this boot under QEMU"
    fi
    log "booting ${disk} through ${firmware} (${memory} MiB, ${vcpus} vCPU, ${accelerator})"
    ;;
esac

boot "$qemu" \
  -machine q35 -accel "$accel" -cpu max \
  -m "$memory" -smp "$vcpus" \
  "${boot_args[@]}" \
  -net none -nographic -monitor none -serial stdio -no-reboot ${qemu_args[@]+"${qemu_args[@]}"}
