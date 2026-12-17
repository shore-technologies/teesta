#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

# disk.raw: a GPT disk whose EFI system partition holds the unified kernel
# image as the removable-media boot file. The guest runs from the initramfs
# inside that image, so the disk has no other partition. Identifiers and
# timestamps are fixed: the same guest.efi gives the same disk, byte for byte.
require_command sgdisk
require_command mkfs.vfat
require_command mmd
require_command mcopy
[[ "$DISK_SIZE_MIB" =~ ^[0-9]+$ ]] || die "disk_size_mib must be a number of MiB, got: ${DISK_SIZE_MIB}"
# Google Cloud takes disks in whole GiB only, Azure in whole MiB.
((DISK_SIZE_MIB >= 1024 && DISK_SIZE_MIB % 1024 == 0)) ||
  die "disk_size_mib must be a multiple of 1024, got: ${DISK_SIZE_MIB}"

disk_guid=54454553-5441-4356-4d00-000000000001
partition_guid=54454553-5441-4356-4d00-000000000002
esp_size_mib=$((DISK_SIZE_MIB - 2))
uki="${OUTPUT_DIR}/guest.efi"
disk="${OUTPUT_DIR}/disk.raw"
esp="${PIPELINE_TMP}/esp.img"
[[ -f "$uki" ]] || die "the unified kernel image was not built: ${uki}"
(($(stat -c %s "$uki") < (esp_size_mib - 16) * 1024 * 1024)) ||
  die "guest.efi does not fit into a disk of ${DISK_SIZE_MIB} MiB; raise disk_size_mib"

# The time stamps of the files are those of SOURCE_DATE_EPOCH, and no earlier
# than 1980-01-01, the first date that FAT can state.
export TZ=UTC SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
((SOURCE_DATE_EPOCH >= 315532800)) || SOURCE_DATE_EPOCH=315532800
rm -f -- "$esp" "$disk"
truncate -s "${esp_size_mib}M" "$esp"
# --invariant fixes the volume ID and the creation time of the file system.
mkfs.vfat -F 32 -n TEESTA --invariant "$esp" > /dev/null
mmd -i "$esp" ::EFI ::EFI/BOOT
mcopy -i "$esp" "$uki" ::EFI/BOOT/BOOTX64.EFI

truncate -s "${DISK_SIZE_MIB}M" "$disk"
sgdisk --clear --set-alignment=2048 --disk-guid="$disk_guid" \
  --new="1:2048:+${esp_size_mib}M" --typecode=1:ef00 --change-name=1:ESP \
  --partition-guid="1:${partition_guid}" "$disk" > /dev/null
dd if="$esp" of="$disk" bs=1M seek=1 conv=notrunc,sparse status=none
rm -f -- "$esp"
chmod 0644 "$disk"

record_tool sgdisk "$(sgdisk --version | head -n 1)"
record_tool mkfs.vfat "$(mkfs.vfat --help 2>&1 | head -n 1)"
record_tool mtools "$(mcopy --version 2>/dev/null | head -n 1)"
log "disk.raw: ${DISK_SIZE_MIB} MiB, EFI system partition with EFI/BOOT/BOOTX64.EFI"
