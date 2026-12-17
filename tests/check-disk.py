#!/usr/bin/env python3
"""Checks the layout of a cvm disk image without mounting it.

  check-disk.py DISK UKI

DISK must be a GPT disk with one EFI system partition that starts at 1 MiB,
formatted as FAT32, whose file EFI/BOOT/BOOTX64.EFI equals UKI, and whose
identifiers and timestamps are the fixed ones of the cvm family.
"""
import struct
import sys
import uuid

SECTOR = 512
DISK_GUID = uuid.UUID("54454553-5441-4356-4d00-000000000001")
PARTITION_GUID = uuid.UUID("54454553-5441-4356-4d00-000000000002")
ESP_TYPE = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
# The volume ID that mkfs.vfat --invariant writes.
VOLUME_ID = 0x1234ABCD


def fail(message):
    raise SystemExit(f"check-disk: {message}")


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    disk = open(sys.argv[1], "rb")
    uki = open(sys.argv[2], "rb").read()
    disk.seek(0, 2)
    size = disk.tell()
    if size % (1 << 30):
        fail(f"the disk is not a whole number of GiB: {size} bytes")

    def read(offset, length):
        disk.seek(offset)
        return disk.read(length)

    mbr = read(0, SECTOR)
    if mbr[510:512] != b"\x55\xaa" or mbr[446 + 4] != 0xEE:
        fail("no protective MBR")
    header = read(SECTOR, 92)
    if header[:8] != b"EFI PART":
        fail("no GPT header")
    first_usable, last_usable = struct.unpack_from("<QQ", header, 40)
    disk_guid = uuid.UUID(bytes_le=header[56:72])
    entries_lba, entry_count, entry_size = struct.unpack_from("<QII", header, 72)
    if disk_guid != DISK_GUID:
        fail(f"disk GUID is {disk_guid}, want {DISK_GUID}")
    backup = read(size - SECTOR, 8)
    if backup != b"EFI PART":
        fail("no backup GPT header in the last sector")
    partitions = []
    for index in range(entry_count):
        entry = read(entries_lba * SECTOR + index * entry_size, entry_size)
        if entry[:16] != bytes(16):
            partitions.append(entry)
    if len(partitions) != 1:
        fail(f"the disk has {len(partitions)} partitions, want 1")
    entry = partitions[0]
    first, last = struct.unpack_from("<QQ", entry, 32)
    if uuid.UUID(bytes_le=entry[:16]) != ESP_TYPE:
        fail("the partition is not an EFI system partition")
    if uuid.UUID(bytes_le=entry[16:32]) != PARTITION_GUID:
        fail("the partition GUID is not the fixed one")
    if first != 2048 or first < first_usable or last > last_usable:
        fail(f"the partition spans sectors {first} to {last}")
    if entry[56:128].decode("utf-16-le").rstrip("\0") != "ESP":
        fail("the partition is not named ESP")

    base = first * SECTOR
    boot = read(base, SECTOR)
    bytes_per_sector, sectors_per_cluster, reserved, fats = struct.unpack_from("<HBHB", boot, 11)
    fat_size, = struct.unpack_from("<I", boot, 36)
    root_cluster, = struct.unpack_from("<I", boot, 44)
    volume_id, = struct.unpack_from("<I", boot, 67)
    if boot[82:90] != b"FAT32   " or bytes_per_sector != SECTOR:
        fail("the partition is not FAT32 with 512-byte sectors")
    if volume_id != VOLUME_ID:
        fail(f"volume ID is {volume_id:08x}, want {VOLUME_ID:08x}")
    if boot[71:82].rstrip() != b"TEESTA":
        fail(f"volume label is {boot[71:82]!r}")
    fat_offset = base + reserved * SECTOR
    data_offset = fat_offset + fats * fat_size * SECTOR
    cluster_size = sectors_per_cluster * SECTOR

    def chain(cluster):
        data = bytearray()
        while 2 <= cluster < 0x0FFFFFF8:
            data += read(data_offset + (cluster - 2) * cluster_size, cluster_size)
            cluster, = struct.unpack("<I", read(fat_offset + cluster * 4, 4))
            cluster &= 0x0FFFFFFF
        return bytes(data)

    def entries(cluster):
        directory = chain(cluster)
        for offset in range(0, len(directory), 32):
            item = directory[offset : offset + 32]
            if item[0] == 0:
                break
            if item[0] == 0xE5 or item[11] == 0x0F or item[11] & 0x08:
                continue
            name = item[:8].decode("ascii").rstrip()
            extension = item[8:11].decode("ascii").rstrip()
            high, = struct.unpack_from("<H", item, 20)
            low, = struct.unpack_from("<H", item, 26)
            length, = struct.unpack_from("<I", item, 28)
            stamps = struct.unpack_from("<HHHHH", item, 14)[:3] + struct.unpack_from("<HH", item, 22)
            yield (name + ("." + extension if extension else "")), item[11], (high << 16) | low, length, stamps

    def find(cluster, name):
        for entry_name, attributes, start, length, stamps in entries(cluster):
            if entry_name == name:
                return attributes, start, length, stamps
        fail(f"{name} is missing on the EFI system partition")

    _, efi, _, _ = find(root_cluster, "EFI")
    _, boot_dir, _, _ = find(efi, "BOOT")
    attributes, start, length, stamps = find(boot_dir, "BOOTX64.EFI")
    if attributes & 0x10:
        fail("EFI/BOOT/BOOTX64.EFI is a directory")
    if chain(start)[:length] != uki:
        fail("EFI/BOOT/BOOTX64.EFI differs from the unified kernel image")
    # 1980-01-01 00:00:00, the FAT date of SOURCE_DATE_EPOCH=0.
    if any(stamp not in (0, 0x0021) for stamp in stamps):
        fail(f"EFI/BOOT/BOOTX64.EFI carries a build time: {stamps}")
    extra = [name for name, *_ in entries(root_cluster) if name not in (".", "..", "EFI")]
    if extra:
        fail(f"unexpected files on the EFI system partition: {extra}")
    print(f"check-disk: {sys.argv[1]}: GPT, one EFI system partition, EFI/BOOT/BOOTX64.EFI of {length} bytes")


if __name__ == "__main__":
    main()
