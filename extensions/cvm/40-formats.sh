#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${script_dir}/../../scripts/lib/common.sh"

# The disk formats that the selected services take. Amazon EC2 takes
# disk.raw as it is.
disk="${OUTPUT_DIR}/disk.raw"
[[ -f "$disk" ]] || die "disk.raw was not built"

artifact_selected() {
  [[ ",${ARTIFACT_NAMES}," == *",$1,"* ]]
}

# Azure: a fixed-size VHD, which is the raw disk followed by a 512-byte
# footer. The footer is written here and not by qemu-img, whose footer holds
# the time of the conversion and a random identifier.
if artifact_selected disk.vhd; then
  vhd="${OUTPUT_DIR}/disk.vhd"
  rm -f -- "$vhd"
  cp --sparse=always "$disk" "$vhd"
  python3 - "$disk" "$vhd" <<'PYEOF'
import hashlib
import struct
import sys

disk, vhd = sys.argv[1:]
digest = hashlib.sha256()
size = 0
with open(disk, "rb") as source:
    while chunk := source.read(1 << 20):
        digest.update(chunk)
        size += len(chunk)
if size % (1 << 20):
    raise SystemExit(f"disk.raw is not a whole number of MiB: {size} bytes")

# CHS geometry as the VHD specification computes it.
sectors = min(size // 512, 65535 * 16 * 255)
if sectors >= 65535 * 16 * 63:
    per_track, heads = 255, 16
    cylinders_times_heads = sectors // per_track
else:
    per_track = 17
    cylinders_times_heads = sectors // per_track
    heads = max((cylinders_times_heads + 1023) // 1024, 4)
    if cylinders_times_heads >= heads * 1024 or heads > 16:
        per_track, heads = 31, 16
        cylinders_times_heads = sectors // per_track
    if cylinders_times_heads >= heads * 1024:
        per_track, heads = 63, 16
        cylinders_times_heads = sectors // per_track
cylinders = cylinders_times_heads // heads

footer = bytearray(512)
struct.pack_into(
    ">8sIIQI4sI4sQQHBBII16sB",
    footer,
    0,
    b"conectix",
    2,  # features: reserved bit
    0x00010000,  # file format version
    0xFFFFFFFFFFFFFFFF,  # data offset: none for a fixed disk
    0,  # time stamp: 2000-01-01
    b"qem2",  # creator application: the value that tells readers to take the size fields, not the geometry
    0x00010000,  # creator version
    b"Wi2k",  # creator host OS
    size,  # original size
    size,  # current size
    cylinders,
    heads,
    per_track,
    2,  # disk type: fixed
    0,  # checksum, filled in below
    digest.digest()[:16],  # unique identifier: derived from the disk content
    0,  # saved state
)
struct.pack_into(">I", footer, 64, ~sum(footer) & 0xFFFFFFFF)
with open(vhd, "ab") as target:
    target.write(footer)
PYEOF
  chmod 0644 "$vhd"
  log "disk.vhd: fixed-size VHD of disk.raw"
fi

# Google Cloud: disk.raw in a gzip-compressed tar archive in the old GNU
# format.
if artifact_selected disk.raw.tar.gz; then
  require_command tar
  archive="${OUTPUT_DIR}/disk.raw.tar.gz"
  rm -f -- "$archive"
  tar --format=oldgnu --sparse --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=0644 \
    -C "$OUTPUT_DIR" -c -f - disk.raw | gzip -9 -n > "$archive"
  chmod 0644 "$archive"
  record_tool tar "$(tar --version | head -n 1)"
  log "disk.raw.tar.gz: disk.raw in an oldgnu tar archive"
fi
