#!/usr/bin/env bash
# Boot the OP-TEE stack under QEMU (TCG): TF-A and OP-TEE OS in the secure
# world of QEMU's virt machine, Linux in the normal world, where /init starts
# tee-supplicant and the start command of the project. DEVELOPMENT ONLY: the
# secure world is emulated, and its keys are those of the OP-TEE OS build.
#
# qemu-system-aarch64 -M virt,secure=on with EL3 (TF-A BL1, BL2 and BL31 from
# flash.bin), OP-TEE OS as the secure payload and EDK2 as BL33, which boots
# the kernel, the initramfs and the command line that QEMU is given. The
# normal-world console is standard output; the secure-world console, where
# OP-TEE OS and the trusted applications write, goes to a log file. The
# machine has no network device.
#
# The build installs this script in the output directory and writes its
# values into it. It needs bash and a qemu-system-aarch64 (QEMU >= 6.0), and
# boots the files beside it after it has checked them against SHA256SUMS,
# where sha256sum is installed.
#
#   run-qemu.sh [--memory MIB] [--timeout SECONDS] [--qemu PATH] [-- QEMU arguments]
#
# Exit status: 0 the guest powered off; 1 a file does not match SHA256SUMS,
# QEMU is missing or too old, or the timeout passed; 2 usage.
#
# Environment: CPU_COUNT (2), SECURE_LOG (secure.log next to this script).
set -euo pipefail

# The values of the build: the stage that installs the script writes them.
target=@TARGET@
cmdline=@CMDLINE@

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CPU_COUNT="${CPU_COUNT:-2}"
SECURE_LOG="${SECURE_LOG:-${here}/secure.log}"
memory=1024
qemu="qemu-system-aarch64"
timeout=0
qemu_args=()
guest_pid=""

log() {
  printf 'optee: %s\n' "$*" >&2
}

fail() {
  log "$*"
  exit 1
}

usage() {
  cat <<'EOF'
Usage: run-qemu.sh [--memory MIB] [--timeout SECONDS] [--qemu PATH] [-- QEMU arguments]

Boots the OP-TEE stack of this directory under QEMU's emulation of Arm
TrustZone: TF-A and OP-TEE OS in the secure world, Linux in the normal world,
where tee-supplicant and the start command of the project run.
The boot is not rooted in hardware: the secure world is emulated.

The console of the normal world is standard output. The console of the
secure world, with the messages of OP-TEE OS and the trusted applications,
is written to secure.log beside this script, or to the file that SECURE_LOG
names. The machine has no network device; one is added after --.

  --memory MIB       memory of the machine; the default is 1024
  --timeout SECONDS  stop QEMU when the guest has not powered off in time;
                     the default 0 waits without a limit
  --qemu PATH        the qemu-system-aarch64 to run (QEMU 6.0 or later); the
                     default is the one on the PATH
  -- ARGUMENTS       further arguments for QEMU
  -h, --help         this text

Environment: CPU_COUNT (2), SECURE_LOG (secure.log beside this script).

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

printf "Booting %s under QEMU's emulation of Arm TrustZone: not rooted in hardware\n" "$target"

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

# check_qemu MAJOR MINOR: QEMU is installed and not older than this version.
check_qemu() {
  local line="" version='version ([0-9]+)\.([0-9]+)'
  command -v "$qemu" >/dev/null 2>&1 ||
    fail "${qemu} not found: install QEMU ${1}.${2} or later, or name one with --qemu"
  read -r line < <("$qemu" --version 2>/dev/null) || true
  [[ "$line" =~ $version ]] || fail "${qemu} does not state its version"
  ((BASH_REMATCH[1] > $1 || (BASH_REMATCH[1] == $1 && BASH_REMATCH[2] >= $2))) ||
    fail "${qemu} is QEMU ${BASH_REMATCH[1]}.${BASH_REMATCH[2]}: the boot needs ${1}.${2} or later"
}

stop_guest() {
  [[ -z "$guest_pid" ]] || kill "$guest_pid" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap stop_guest EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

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

for file in flash.bin Image initrd.cpio.gz; do
  [[ -r "${here}/${file}" ]] || fail "missing ${here}/${file}"
done
check_files flash.bin Image initrd.cpio.gz
# The guest powers off through the secure GPIO of the virt machine, which
# QEMU has from 6.0 on.
check_qemu 6 0

if ! { mkdir -p "$(dirname "$SECURE_LOG")" && : > "$SECURE_LOG"; } 2>/dev/null; then
  fail "cannot write the log of the secure world, ${SECURE_LOG}: name a file with SECURE_LOG"
fi

log "booting TF-A + OP-TEE OS + Linux (${memory} MiB, ${CPU_COUNT} vCPU, TCG); the secure world writes to ${SECURE_LOG}"
boot "$qemu" \
  -M virt,secure=on,gic-version=3,acpi=off \
  -cpu cortex-a57 \
  -accel tcg,thread=multi \
  -m "$memory" -smp "$CPU_COUNT" \
  -bios "${here}/flash.bin" \
  -kernel "${here}/Image" -initrd "${here}/initrd.cpio.gz" \
  -append "$cmdline" \
  -net none -nographic -monitor none -no-reboot \
  -serial stdio -serial "file:${SECURE_LOG}" ${qemu_args[@]+"${qemu_args[@]}"}
