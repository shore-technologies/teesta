#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

# Reference values per service, named <service>.<register>. Only values that
# follow from the unified kernel image alone are computed. What a provider's
# firmware defines is recorded as not computed, with the reason.
uki="${OUTPUT_DIR}/guest.efi"
[[ -f "$uki" ]] || die "the unified kernel image was not built: ${uki}"

service_selected() {
  [[ ",${SERVICES}," == *",$1,"* ]]
}

# Amazon EC2 instance attestation: NitroTPM PCR4 and PCR12 for booting this
# UKI, by AWS's own tool.
if service_selected aws-ec2; then
  if command -v nitro-tpm-pcr-compute >/dev/null 2>&1; then
    tool_version="$(nitro-tpm-pcr-compute --version 2>/dev/null | head -n 1)"
    record_tool nitro-tpm-pcr-compute "$tool_version"
    if computed="$(nitro-tpm-pcr-compute --image "$uki" 2>"${PIPELINE_TMP}/nitro-tpm-pcr-compute.err")"; then
      mapfile -t pcr < <(printf '%s' "$computed" | python3 -c '
import json
import sys

measurements = json.load(sys.stdin)["Measurements"]
if not measurements["HashAlgorithm"].startswith("SHA384"):
    raise SystemExit("unexpected hash algorithm: " + measurements["HashAlgorithm"])
print(measurements["PCR4"].lower())
print(measurements["PCR12"].lower())
') || die "nitro-tpm-pcr-compute printed an unexpected result"
      method="${tool_version} --image guest.efi: UEFI boot of this image as the first boot application, Secure Boot not considered"
      record_measurement aws-ec2.PCR4 sha384 "${pcr[0]}" "$method"
      record_measurement aws-ec2.PCR12 sha384 "${pcr[1]}" "$method"
    else
      reason="nitro-tpm-pcr-compute failed: $(tr '\n' ' ' < "${PIPELINE_TMP}/nitro-tpm-pcr-compute.err")"
      record_not_computed aws-ec2.PCR4 "$reason"
      record_not_computed aws-ec2.PCR12 "$reason"
    fi
  else
    for register in PCR4 PCR12; do
      record_not_computed "aws-ec2.${register}" "nitro-tpm-pcr-compute is not installed in the builder; the firmware's measurement of the boot application is not reimplemented here"
    done
  fi
fi

# Azure confidential VMs: PCR11 of the virtual TPM, which the stub of the UKI
# extends with each of its sections. The guest has no systemd, so no boot
# phase is measured after that. The value is computed from the sections of
# the image and checked against systemd-measure, which prints the value after
# the first boot phase.
if service_selected azure-snp || service_selected azure-tdx; then
  measure="${SYSTEMD_MEASURE:-/usr/lib/systemd/systemd-measure}"
  if [[ -x "$measure" ]] && python3 -c 'import pefile' 2>/dev/null; then
    sections="${PIPELINE_TMP}/uki-sections"
    rm -rf -- "$sections"
    mkdir -p "$sections"
    pcr11="$(python3 - "$uki" "$sections" <<'PYEOF'
import hashlib
import pathlib
import sys

import pefile

# The order in which the stub measures the sections that are present.
ORDER = [".linux", ".osrel", ".cmdline", ".initrd", ".splash", ".dtb", ".uname", ".sbat", ".pcrpkey"]
image = pefile.PE(sys.argv[1], fast_load=True)
found = {}
for section in image.sections:
    name = section.Name.rstrip(b"\0").decode()
    if name in ORDER:
        found[name] = section.get_data()[: section.Misc_VirtualSize]
pcr = bytes(32)
for name in ORDER:
    if name not in found:
        continue
    pathlib.Path(sys.argv[2], name[1:]).write_bytes(found[name])
    pcr = hashlib.sha256(pcr + hashlib.sha256(name.encode() + b"\0").digest()).digest()
    pcr = hashlib.sha256(pcr + hashlib.sha256(found[name]).digest()).digest()
print(pcr.hex())
print(hashlib.sha256(pcr + hashlib.sha256(b"enter-initrd").digest()).hexdigest())
PYEOF
)" || die "could not read the sections of guest.efi"
    mapfile -t pcr11 <<< "$pcr11"
    measure_args=(--bank=sha256 --phase=enter-initrd)
    for section in linux osrel cmdline initrd splash dtb uname sbat pcrpkey; do
      [[ ! -f "${sections}/${section}" ]] || measure_args+=("--${section}=${sections}/${section}")
    done
    checked="$("$measure" calculate "${measure_args[@]}" | sed -n 's/^11:sha256=//p' | head -n 1)"
    [[ "$checked" == "${pcr11[1]}" ]] ||
      die "PCR11 of guest.efi disagrees with systemd-measure after the first boot phase: ${pcr11[1]} and ${checked}"
    tool_version="$("$measure" --version | head -n 1)"
    record_tool systemd-measure "$tool_version"
    method="sections of guest.efi as its stub measures them, before any boot phase; checked against ${tool_version} calculate"
    for service in azure-snp azure-tdx; do
      ! service_selected "$service" || record_measurement "${service}.PCR11" sha256 "${pcr11[0]}" "$method"
    done
    rm -rf -- "$sections"
  else
    for service in azure-snp azure-tdx; do
      ! service_selected "$service" ||
        record_not_computed "${service}.PCR11" "systemd-measure or python3-pefile is not installed in the builder"
    done
  fi
fi

# On Azure the hardware report measures Microsoft's paravisor, which runs the
# virtual TPM that reports PCR 11. The PCR values are worth what that code is
# worth, and the build has no reference value for it.
for service in azure-snp azure-tdx; do
  ! service_selected "$service" ||
    record_not_computed "${service}.PARAVISOR" "the measurement of the hardware report on Azure is that of the paravisor of Microsoft, which runs the virtual TPM; the build has no reference value for it"
done

# The hardware reports of these services describe the provider's firmware,
# which loads the image from the disk afterwards.
! service_selected aws-snp ||
  record_not_computed aws-snp.MEASUREMENT "the SEV-SNP launch measurement on Amazon EC2 covers the firmware of AWS only; the image is loaded from the disk after it"
! service_selected gcp-snp ||
  record_not_computed gcp-snp.MEASUREMENT "the SEV-SNP launch measurement on Google Cloud covers the firmware of Google only; the image is loaded from the disk after it"
if service_selected gcp-tdx; then
  record_not_computed gcp-tdx.MRTD "MRTD on Google Cloud is the measurement of the firmware of Google"
  for register in RTMR1 RTMR2; do
    record_not_computed "gcp-tdx.${register}" "the event log of the firmware of Google for a boot from disk has not been reproduced offline"
  done
fi
