#!/usr/bin/env bash
# Boot the Arm CCA stack under QEMU (TCG) and, inside it, the realm with the
# payload. DEVELOPMENT ONLY: the realm token the RMM produces is genuine in
# format, but on QEMU the realm attestation key and the platform token are
# public TF-A test values, so anyone can forge them.
#
# qemu-system-aarch64 -M virt with EL3 (TF-A BL1/BL2/BL31 from flash.bin),
# EL2 (TF-RMM in the realm world, the CCA host kernel in the normal world)
# and FEAT_RME (-cpu max,x-rme=on). The host kernel boots from fw_cfg via the
# UEFI BL33 and runs its init, which launches the realm with `lkvm run
# --realm`. Everything is TCG.
#
# The build installs this script in the output directory and writes its
# values into it. It needs bash and a qemu-system-aarch64 with FEAT_RME
# support (QEMU >= 9.0), and boots the files beside it after it has checked
# them against SHA256SUMS, where sha256sum is installed.
#
#   run-qemu.sh [--memory MIB] [--timeout SECONDS] [--qemu PATH] [-- QEMU arguments]
#
# Exit status: 0 the guest powered off; 1 a file does not match SHA256SUMS,
# QEMU is missing or too old, or the timeout passed; 2 usage.
#
# Environment: MEMORY (3G), CPU_COUNT (4), REALM_MEM_MIB (512), REALM_CPUS
# (1), CONSOLE_LOG (console.log next to this script; "-" for stdout), QEMU
# (qemu-system-aarch64). --memory and --qemu come before MEMORY and QEMU.
set -euo pipefail

# The value of the build: the stage that installs the script writes it.
target=@TARGET@

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MEMORY="${MEMORY:-3G}"
CPU_COUNT="${CPU_COUNT:-4}"
REALM_MEM_MIB="${REALM_MEM_MIB:-512}"
REALM_CPUS="${REALM_CPUS:-1}"
CONSOLE_LOG="${CONSOLE_LOG:-${here}/console.log}"
QEMU="${QEMU:-qemu-system-aarch64}"
timeout=0
qemu_args=()
guest_pid=""

log() {
  printf 'cca: %s\n' "$*" >&2
}

fail() {
  log "$*"
  exit 1
}

usage() {
  cat <<'EOF'
Usage: run-qemu.sh [--memory MIB] [--timeout SECONDS] [--qemu PATH] [-- QEMU arguments]

Boots the Arm CCA stack of this directory under QEMU's emulation of Arm CCA
and, inside it, the realm with the payload.
The boot is not rooted in hardware: the realm attestation key and the
platform token are public test values.

  --memory MIB       memory of the CCA host; the default is 3072
  --timeout SECONDS  stop QEMU when the guest has not powered off in time;
                     the default 0 waits without a limit
  --qemu PATH        the qemu-system-aarch64 to run (QEMU 9.0 or later); the
                     default is the one on the PATH
  -- ARGUMENTS       further arguments for QEMU
  -h, --help         this text

Environment: MEMORY, CPU_COUNT (4), REALM_MEM_MIB (512), REALM_CPUS (1),
CONSOLE_LOG (console.log beside this script; "-" for standard output), QEMU.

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
      MEMORY="$2"
      shift 2
      ;;
    --timeout)
      [[ "${2:-}" =~ ^(0|[1-9][0-9]*)$ ]] || usage_error "--timeout takes a number of seconds"
      timeout="$2"
      shift 2
      ;;
    --qemu)
      [[ -n "${2:-}" ]] || usage_error "--qemu takes the path of a QEMU binary"
      QEMU="$2"
      shift 2
      ;;
    --) shift; qemu_args=("$@"); break ;;
    -h | --help) usage; exit 0 ;;
    *) usage_error "unknown option: ${1}" ;;
  esac
done

printf "Booting %s under QEMU's emulation of Arm CCA: not rooted in hardware\n" "$target"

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
  command -v "$QEMU" >/dev/null 2>&1 ||
    fail "${QEMU} not found: install QEMU ${1}.${2} or later, or name one with --qemu"
  read -r line < <("$QEMU" --version 2>/dev/null) || true
  [[ "$line" =~ $version ]] || fail "${QEMU} does not state its version"
  ((BASH_REMATCH[1] > $1 || (BASH_REMATCH[1] == $1 && BASH_REMATCH[2] >= $2))) ||
    fail "${QEMU} is QEMU ${BASH_REMATCH[1]}.${BASH_REMATCH[2]}: the boot needs ${1}.${2} or later"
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

for file in flash.bin Image host-initrd.cpio.gz; do
  [[ -r "${here}/${file}" ]] || fail "missing ${here}/${file}"
done
check_files flash.bin Image host-initrd.cpio.gz
check_qemu 9 0

serial=(-serial stdio)
if [[ "$CONSOLE_LOG" != - ]]; then
  mkdir -p "$(dirname "$CONSOLE_LOG")"
  : > "$CONSOLE_LOG"
  serial=(-serial "file:${CONSOLE_LOG}")
fi

log "booting TF-A + TF-RMM + CCA host (${MEMORY}, ${CPU_COUNT} vCPU, TCG); realm ${REALM_MEM_MIB} MiB, ${REALM_CPUS} vCPU"
boot "$QEMU" \
  -M virt,virtualization=on,secure=on,gic-version=3,acpi=off \
  -cpu max,x-rme=on,sme=off,pauth-impdef=on \
  -accel tcg,thread=multi \
  -m "$MEMORY" -smp "$CPU_COUNT" \
  -bios "${here}/flash.bin" \
  -kernel "${here}/Image" -initrd "${here}/host-initrd.cpio.gz" \
  -append "console=ttyAMA0 kvm-arm.mode=rmm rdinit=/init cca.realm_mem=${REALM_MEM_MIB} cca.realm_cpus=${REALM_CPUS}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -net none -nographic -monitor none -no-reboot "${serial[@]}" ${qemu_args[@]+"${qemu_args[@]}"}
