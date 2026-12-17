#!/usr/bin/env python3
"""Compute the MRTD of a TD launched from a TDVF firmware image.

The TDX module extends MRTD with one TDH.MEM.PAGE.ADD record per added page
and, for sections flagged MR_EXTEND, one TDH.MR.EXTEND record plus the data
for every 256-byte chunk of that page. The sections come from the TDVF
metadata table of the firmware image (TDX Virtual Firmware Design Guide,
"TDVF Metadata"). The order (page by page, in section order) is the one
QEMU/KVM uses; another VMM may add pages in a different order.
"""
import hashlib
import struct
import sys
import uuid

TABLE_FOOTER_GUID = uuid.UUID("96b582de-1fb2-45f7-baea-a366c55a082d").bytes_le
TDX_METADATA_OFFSET_GUID = uuid.UUID("e47a6535-984a-4798-865e-4685a7bf8ec2").bytes_le
PAGE_SIZE = 0x1000
EXTEND_CHUNK = 0x100
ATTRIBUTE_MR_EXTEND = 0x1
ATTRIBUTE_PAGE_AUG = 0x2


def fail(message: str) -> None:
    raise SystemExit(message)


def metadata_sections(firmware: bytes) -> list[tuple[int, int, int, int, int, int]]:
    end = len(firmware) - 0x20
    if end < 18 or firmware[end - 16 : end] != TABLE_FOOTER_GUID:
        fail("firmware has no GUIDed table footer; it is not an OVMF/TDVF image")
    (table_length,) = struct.unpack_from("<H", firmware, end - 18)
    if table_length < 18 or table_length > end:
        fail("firmware GUIDed table has an invalid length")
    start = end - table_length
    cursor = end - 18
    descriptor = None
    while cursor - 18 >= start:
        guid = firmware[cursor - 16 : cursor]
        (entry_length,) = struct.unpack_from("<H", firmware, cursor - 18)
        if entry_length < 18 or cursor - entry_length < start:
            fail("firmware GUIDed table has an invalid entry length")
        if guid == TDX_METADATA_OFFSET_GUID:
            (offset,) = struct.unpack_from("<I", firmware, cursor - 22)
            descriptor = len(firmware) - offset
            break
        cursor -= entry_length
    if descriptor is None:
        fail("firmware has no TDX metadata; it was not built as a TDVF")
    signature, _length, version, count = struct.unpack_from("<4sIII", firmware, descriptor)
    if signature != b"TDVF" or version != 1:
        fail("firmware TDX metadata descriptor is not a version 1 TDVF descriptor")
    sections = []
    for index in range(count):
        section = struct.unpack_from("<IIQQII", firmware, descriptor + 16 + 32 * index)
        data_offset, raw_size, address, memory_size, _kind, attributes = section
        if address % PAGE_SIZE or memory_size % PAGE_SIZE:
            fail(f"TDVF section {index} is not page aligned")
        if attributes & ATTRIBUTE_MR_EXTEND and (raw_size < memory_size or data_offset + raw_size > len(firmware)):
            fail(f"TDVF section {index} is measured but not fully backed by the image")
        sections.append(section)
    return sections


def mrtd(firmware: bytes) -> str:
    digest = hashlib.sha384()
    for data_offset, _raw_size, address, memory_size, _kind, attributes in metadata_sections(firmware):
        for page in range(memory_size // PAGE_SIZE):
            if not attributes & ATTRIBUTE_PAGE_AUG:
                digest.update(struct.pack("<16sQ104x", b"MEM.PAGE.ADD", address + page * PAGE_SIZE))
            if attributes & ATTRIBUTE_MR_EXTEND:
                for chunk in range(0, PAGE_SIZE, EXTEND_CHUNK):
                    offset = page * PAGE_SIZE + chunk
                    digest.update(struct.pack("<16sQ104x", b"MR.EXTEND", address + offset))
                    digest.update(firmware[data_offset + offset : data_offset + offset + EXTEND_CHUNK])
    return digest.hexdigest()


def main() -> None:
    if len(sys.argv) != 2:
        fail("usage: mrtd.py FIRMWARE")
    with open(sys.argv[1], "rb") as handle:
        print(mrtd(handle.read()))


if __name__ == "__main__":
    main()
