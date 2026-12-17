#!/usr/bin/env bash
# Boot an EIF under QEMU's nitro-enclave machine with the parent-side
# plumbing a Nitro host provides. DEVELOPMENT ONLY. This is the entrypoint
# of the image built from emulator.Dockerfile:
#
#   docker run --rm --network host --device /dev/kvm --device /dev/vsock \
#     --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
#     -v "$PWD:/emu" tee-nitro-emu
#
# (docker's default seccomp and AppArmor profiles refuse socket(AF_VSOCK),
# which vhost-device-vsock's forwarding and the socat bridges need.)
#
# What it starts, all inside the container (host network namespace, so the
# vsock and TCP ports below are the host's):
#   * vhost-device-vsock: the enclave's virtio-vsock backend (vhost-user).
#     forward-cid=1 maps every enclave connection to the host's vsock
#     loopback (CID 1, kernel module vsock_loopback) on the same port, and
#     forward-listen=$VSOCK_LISTEN_PORT exposes the enclave's listener there;
#   * the boot heartbeat: the EIF's init dials the parent on vsock port 9000,
#     sends 0xB7 and waits for it back before starting the application;
#   * outbound: one socat bridge per entry of $VSOCK_TABLE
#     ({"host:port": vsockPort}), vsock port -> TCP host:port, without the
#     allowlist vsock-proxy applies on a Nitro host;
#   * inbound: TCP 127.0.0.1:$TCP_PORT -> the enclave's vsock listener
#     $VSOCK_LISTEN_PORT. Further enclave listeners (EXTRA_LISTEN_PORTS) are
#     reachable at vsock 1:<port>;
#   * qemu-system-x86_64 -M nitro-enclave -kernel $EIF, serial console to
#     $CONSOLE_LOG. Exits (and stops the container) when the VM stops.
#
# Evidence: the teesta guest tool of the enclave connects to its parent on
# the vsock port of the build (attest_vsock_port, 9100), which forward-cid=1
# maps to the host. Start the listener on the host before the enclave boots:
#
#   teesta attest request --nonce HEX --tee nitro --serve-vsock 9100 --out evidence.json
#
# The emulated security module does not sign its documents, so they verify
# only with --allow-unsigned and are rooted in nothing.
#
# Environment: EIF (/emu/enclave.eif), VSOCK_TABLE (/emu/vsock-table.json,
# optional), EXTRA_LISTEN_PORTS (none; '+'-separated), CID (16), MEMORY_MIB
# (1024), CPU_COUNT (2), TCP_PORT (18080), VSOCK_LISTEN_PORT (8080),
# HEARTBEAT_PORT (9000), CONSOLE_LOG (/emu/console.log), ENCLAVE_ID
# (tee-nitro-emu).
set -euo pipefail

EIF="${EIF:-/emu/enclave.eif}"
VSOCK_TABLE="${VSOCK_TABLE:-/emu/vsock-table.json}"
CID="${CID:-16}"
MEMORY_MIB="${MEMORY_MIB:-1024}"
CPU_COUNT="${CPU_COUNT:-2}"
TCP_PORT="${TCP_PORT:-18080}"
VSOCK_LISTEN_PORT="${VSOCK_LISTEN_PORT:-8080}"
HEARTBEAT_PORT="${HEARTBEAT_PORT:-9000}"
CONSOLE_LOG="${CONSOLE_LOG:-/emu/console.log}"
ENCLAVE_ID="${ENCLAVE_ID:-tee-nitro-emu}"
EXTRA_LISTEN_PORTS="${EXTRA_LISTEN_PORTS:-}"
socket="/run/vhost-vsock-${CID}.sock"

log() {
  printf 'nitro-emu: %s\n' "$*" >&2
}

[[ -r "$EIF" ]] || { log "no EIF at ${EIF}"; exit 1; }
[[ -c /dev/kvm ]] || { log "/dev/kvm missing (docker run --device /dev/kvm)"; exit 1; }

pids=()
cleanup() {
  kill "${pids[@]}" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 143' INT TERM

rm -f -- "$socket"
listen_ports="${VSOCK_LISTEN_PORT}${EXTRA_LISTEN_PORTS:++$EXTRA_LISTEN_PORTS}"
log "vhost-device-vsock guest-cid=${CID} forward-cid=1 forward-listen=${listen_ports}"
vhost-device-vsock --vm "guest-cid=${CID},socket=${socket},forward-cid=1,forward-listen=${listen_ports}" &
pids+=("$!")

# Heartbeat: echo the byte back (cat), connection by connection.
socat "VSOCK-LISTEN:${HEARTBEAT_PORT},reuseaddr,fork" EXEC:cat &
pids+=("$!")

if [[ -r "$VSOCK_TABLE" ]]; then
  while read -r vport host port; do
    log "outbound vsock ${vport} -> tcp ${host}:${port}"
    socat "VSOCK-LISTEN:${vport},reuseaddr,fork" "TCP:${host}:${port}" &
    pids+=("$!")
  done < <(jq -r 'to_entries[] | "\(.value) \(.key | split(":")[0]) \(.key | split(":")[1])"' "$VSOCK_TABLE")
fi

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

for _ in $(seq 50); do
  [[ -S "$socket" ]] && break
  sleep 0.1
done
[[ -S "$socket" ]] || { log "vhost-device-vsock did not create ${socket}"; exit 1; }

log "booting ${EIF} (cid ${CID}, ${MEMORY_MIB} MiB, ${CPU_COUNT} vCPU), console -> ${CONSOLE_LOG}"
: > "$CONSOLE_LOG"
qemu-system-x86_64 -M "nitro-enclave,vsock=c,id=${ENCLAVE_ID}" \
  -kernel "$EIF" -m "$MEMORY_MIB" -smp "$CPU_COUNT" \
  -enable-kvm -cpu host -no-reboot -nographic -monitor none -serial "file:${CONSOLE_LOG}" \
  -chardev "socket,id=c,path=${socket}"
