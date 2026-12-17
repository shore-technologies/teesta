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
# Run it from the target's output directory; it needs a qemu-system-aarch64
# with FEAT_RME support (QEMU >= 9.0).
#
# Environment: MEMORY (3G), CPU_COUNT (4), REALM_MEM_MIB (512), REALM_CPUS
# (1), CONSOLE_LOG (console.log next to this script; "-" for stdout), QEMU
# (qemu-system-aarch64), REQUEST_DISK (a request disk image written by
# `teesta attest request`; the host passes it on to the realm, whose guest
# tool prints evidence for it on the console).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MEMORY="${MEMORY:-3G}"
CPU_COUNT="${CPU_COUNT:-4}"
REALM_MEM_MIB="${REALM_MEM_MIB:-512}"
REALM_CPUS="${REALM_CPUS:-1}"
CONSOLE_LOG="${CONSOLE_LOG:-${here}/console.log}"
QEMU="${QEMU:-qemu-system-aarch64}"
REQUEST_DISK="${REQUEST_DISK:-}"

log() {
  printf 'cca-emu: %s\n' "$*" >&2
}

command -v "$QEMU" >/dev/null 2>&1 || { log "${QEMU} not found"; exit 1; }
for file in flash.bin Image host-initrd.cpio.gz; do
  [[ -r "${here}/${file}" ]] || { log "missing ${here}/${file}"; exit 1; }
done

serial=(-serial stdio)
if [[ "$CONSOLE_LOG" != - ]]; then
  mkdir -p "$(dirname "$CONSOLE_LOG")"
  : > "$CONSOLE_LOG"
  serial=(-serial "file:${CONSOLE_LOG}")
fi

request=()
if [[ -n "$REQUEST_DISK" ]]; then
  [[ -r "$REQUEST_DISK" ]] || { log "missing request disk ${REQUEST_DISK}"; exit 1; }
  [[ "$REQUEST_DISK" != *,* ]] || { log "the request disk path must not contain a comma"; exit 1; }
  request=(-drive "file=${REQUEST_DISK},format=raw,if=none,id=teesta-request,readonly=on"
    -device virtio-blk-pci,drive=teesta-request)
fi

log "booting TF-A + TF-RMM + CCA host (${MEMORY}, ${CPU_COUNT} vCPU, TCG); realm ${REALM_MEM_MIB} MiB, ${REALM_CPUS} vCPU"
exec "$QEMU" \
  -M virt,virtualization=on,secure=on,gic-version=3,acpi=off \
  -cpu max,x-rme=on,sme=off,pauth-impdef=on \
  -accel tcg,thread=multi \
  -m "$MEMORY" -smp "$CPU_COUNT" \
  -bios "${here}/flash.bin" \
  -kernel "${here}/Image" -initrd "${here}/host-initrd.cpio.gz" \
  -append "console=ttyAMA0 kvm-arm.mode=rmm rdinit=/init cca.realm_mem=${REALM_MEM_MIB} cca.realm_cpus=${REALM_CPUS}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  ${request[@]+"${request[@]}"} \
  -nographic -monitor none -no-reboot "${serial[@]}"
