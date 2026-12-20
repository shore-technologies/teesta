#!/usr/bin/env bash
# Boot an EIF under QEMU's nitro-enclave machine with the parent-side
# plumbing a Nitro host provides. DEVELOPMENT ONLY. The build installs this
# script in the output directory and writes its values into it; it is the
# entrypoint of the image built from emulator.Dockerfile, which runs it from
# the output directory mounted on /output:
#
#   docker run --rm --network host --device /dev/kvm --device /dev/vsock \
#     --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
#     -v "$PWD:/output" tee-nitro-qemu [options]
#
# (docker's default seccomp and AppArmor profiles refuse socket(AF_VSOCK),
# which vhost-device-vsock's forwarding and the socat bridges need.)
#
#   run-qemu.sh [--memory MIB] [--timeout SECONDS] [--qemu PATH] [-- QEMU arguments]
#
# Exit status: 0 the guest powered off; 1 a file does not match SHA256SUMS,
# QEMU is missing or too old, or the timeout passed; 2 usage.
#
# The EIF beside the script is checked against SHA256SUMS, where sha256sum is
# installed. What the script starts, all inside the container (host network
# namespace, so the vsock and TCP ports below are the host's):
#   * vhost-device-vsock: the enclave's virtio-vsock backend (vhost-user).
#     forward-cid=1 maps every enclave connection to the host's vsock
#     loopback (CID 1, kernel module vsock_loopback) on the same port, and
#     forward-listen=$VSOCK_LISTEN_PORT exposes the enclave's listener there;
#   * the boot heartbeat: the EIF's init dials the parent on vsock port 9000,
#     sends 0xB7 and waits for it back before starting the application;
#   * outbound: one socat bridge per entry of the vsock table that the build
#     had (vsock-table.json of the parent configuration, {"host:port":
#     vsockPort}), vsock port -> TCP host:port, without the allowlist
#     vsock-proxy applies on a Nitro host;
#   * inbound: TCP 127.0.0.1:$TCP_PORT -> the enclave's vsock listener
#     $VSOCK_LISTEN_PORT. Further enclave listeners (EXTRA_LISTEN_PORTS) are
#     reachable at vsock 1:<port>;
#   * qemu-system-x86_64 -M nitro-enclave -kernel <EIF> (QEMU >= 9.2, with
#     KVM), serial console to $CONSOLE_LOG. Ends (and stops the container)
#     when the VM stops.
#
# Environment: EXTRA_LISTEN_PORTS (none; '+'-separated), CID (16), MEMORY_MIB
# (1024), CPU_COUNT (2), TCP_PORT (18080), VSOCK_LISTEN_PORT (8080),
# HEARTBEAT_PORT (9000), CONSOLE_LOG (console.log next to this script),
# ENCLAVE_ID (tee-nitro-emulator), INBOUND_DELAY (0.2). --memory comes before
# MEMORY_MIB.
set -euo pipefail

# The values of the build: the stage that installs the script writes them.
target=@TARGET@
eif_name=@EIF_NAME@
# One "VSOCK_PORT HOST TCP_PORT" for each entry of the vsock table.
outbound_routes=(@OUTBOUND_ROUTES@)

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
eif="${here}/${eif_name}"
CID="${CID:-16}"
MEMORY_MIB="${MEMORY_MIB:-1024}"
CPU_COUNT="${CPU_COUNT:-2}"
TCP_PORT="${TCP_PORT:-18080}"
VSOCK_LISTEN_PORT="${VSOCK_LISTEN_PORT:-8080}"
HEARTBEAT_PORT="${HEARTBEAT_PORT:-9000}"
CONSOLE_LOG="${CONSOLE_LOG:-${here}/console.log}"
ENCLAVE_ID="${ENCLAVE_ID:-tee-nitro-emulator}"
EXTRA_LISTEN_PORTS="${EXTRA_LISTEN_PORTS:-}"
qemu="qemu-system-x86_64"
timeout=0
qemu_args=()
guest_pid=""
run_dir=""
pids=()

log() {
  printf 'nitro: %s\n' "$*" >&2
}

fail() {
  log "$*"
  exit 1
}

usage() {
  cat <<'EOF'
Usage: run-qemu.sh [--memory MIB] [--timeout SECONDS] [--qemu PATH] [-- QEMU arguments]

Boots the enclave image of this directory under QEMU's emulation of AWS
Nitro Enclaves, with the vsock plumbing of a parent instance. The boot is
not rooted in hardware: the attestation documents of the emulated NSM are
not signed by AWS. The script is the entrypoint of the image built from
emulator.Dockerfile, which has the QEMU and the vsock tools that it needs.

  --memory MIB       memory of the enclave; the default is 1024
  --timeout SECONDS  stop QEMU when the guest has not powered off in time;
                     the default 0 waits without a limit
  --qemu PATH        the qemu-system-x86_64 to run (QEMU 9.2 or later with
                     the nitro-enclave machine); the default is the one on
                     the PATH
  -- ARGUMENTS       further arguments for QEMU
  -h, --help         this text

Environment: MEMORY_MIB, CPU_COUNT (2), CID (16), TCP_PORT (18080),
VSOCK_LISTEN_PORT (8080), EXTRA_LISTEN_PORTS, HEARTBEAT_PORT (9000),
CONSOLE_LOG (console.log beside this script), ENCLAVE_ID, INBOUND_DELAY.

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
      MEMORY_MIB="$2"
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

printf "Booting %s under QEMU's emulation of AWS Nitro Enclaves: not rooted in hardware\n" "$target"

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

cleanup() {
  [[ -z "$guest_pid" ]] || kill "$guest_pid" 2>/dev/null || true
  [[ "${#pids[@]}" == 0 ]] || kill "${pids[@]}" 2>/dev/null || true
  wait 2>/dev/null || true
  [[ -z "$run_dir" ]] || rm -rf -- "$run_dir"
}
trap cleanup EXIT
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

[[ -r "$eif" ]] || fail "no EIF at ${eif}"
check_files "$eif_name"
check_qemu 9 2
machines="$("$qemu" -machine help 2>/dev/null)" || true
[[ $'\n'"$machines" == *$'\n'"nitro-enclave "* ]] ||
  fail "${qemu} has no nitro-enclave machine: it is in a QEMU that is built with libcbor and gnutls"
[[ -r /dev/kvm && -w /dev/kvm ]] || fail "/dev/kvm is not usable (docker run --device /dev/kvm)"
for tool in vhost-device-vsock socat; do
  command -v "$tool" >/dev/null 2>&1 || fail "${tool} not found: the image of emulator.Dockerfile has it"
done

run_dir="$(mktemp -d)"
socket="${run_dir}/vhost-vsock-${CID}.sock"
listen_ports="${VSOCK_LISTEN_PORT}${EXTRA_LISTEN_PORTS:++$EXTRA_LISTEN_PORTS}"
log "vhost-device-vsock guest-cid=${CID} forward-cid=1 forward-listen=${listen_ports}"
vhost-device-vsock --vm "guest-cid=${CID},socket=${socket},forward-cid=1,forward-listen=${listen_ports}" &
pids+=("$!")

# Heartbeat: echo the byte back (cat), connection by connection.
socat "VSOCK-LISTEN:${HEARTBEAT_PORT},reuseaddr,fork" EXEC:cat &
pids+=("$!")

for route in ${outbound_routes[@]+"${outbound_routes[@]}"}; do
  read -r vport host port <<< "$route"
  log "outbound vsock ${vport} -> tcp ${host}:${port}"
  socat "VSOCK-LISTEN:${vport},reuseaddr,fork" "TCP:${host}:${port}" &
  pids+=("$!")
done

log "inbound tcp 127.0.0.1:${TCP_PORT} -> vsock 1:${VSOCK_LISTEN_PORT} (enclave ${CID}:${VSOCK_LISTEN_PORT})"
# vhost-device-vsock 0.3.0 resets a host-initiated connection whose first
# bytes arrive before the guest's RESPONSE. So each accepted TCP connection
# opens the vsock stream first and holds the client's bytes back for
# INBOUND_DELAY seconds; on a real Nitro parent the delay is 0.
export INBOUND_DELAY="${INBOUND_DELAY:-0.2}" VSOCK_LISTEN_PORT
# shellcheck disable=SC2016 # expanded by the per-connection shell
socat "TCP-LISTEN:${TCP_PORT},bind=127.0.0.1,reuseaddr,fork" \
  SYSTEM:'{ sleep "$INBOUND_DELAY"; cat; } | socat -t 30 - "VSOCK-CONNECT:1:$VSOCK_LISTEN_PORT"' &
pids+=("$!")

for _ in {1..50}; do
  [[ -S "$socket" ]] && break
  sleep 0.1
done
[[ -S "$socket" ]] || fail "vhost-device-vsock did not create ${socket}"

log "booting ${eif} (cid ${CID}, ${MEMORY_MIB} MiB, ${CPU_COUNT} vCPU), console -> ${CONSOLE_LOG}"
: > "$CONSOLE_LOG"
boot "$qemu" -M "nitro-enclave,vsock=c,id=${ENCLAVE_ID}" \
  -kernel "$eif" -m "$MEMORY_MIB" -smp "$CPU_COUNT" \
  -enable-kvm -cpu host -no-reboot -nographic -monitor none -serial "file:${CONSOLE_LOG}" \
  -chardev "socket,id=c,path=${socket}" ${qemu_args[@]+"${qemu_args[@]}"}
