# relocs.py
#
# Reading and writing the PE base relocation table.

from __future__ import annotations

import struct

from exceptions import (
    PatchApplyError,
)

DIRECTORY_BASERELOC = 5

IMAGE_REL_BASED_ABSOLUTE = 0
IMAGE_REL_BASED_DIR64 = 10

PAGE = 0x1000


def parse(
    table: bytes,
) -> list[tuple[int, int]]:
    """
    [(rva, type)] of every entry except padding.
    """

    entries = []

    offset = 0

    while offset + 8 <= len(table):

        page, size = struct.unpack_from("<II", table, offset)

        if size < 8 or offset + size > len(table):

            if page == 0 and size == 0:
                break

            raise PatchApplyError(
                "Base relocation table of the target is damaged"
            )

        for i in range(offset + 8, offset + size, 2):

            value = struct.unpack_from("<H", table, i)[0]

            kind = value >> 12

            if kind != IMAGE_REL_BASED_ABSOLUTE:
                entries.append((page + (value & 0xFFF), kind))

        offset += size

    return entries


def build(
    entries,
) -> bytes:
    """
    Table bytes for [(rva, type)], one block per 4 KB page.
    """

    pages = {}

    for rva, kind in sorted(set(entries)):
        pages.setdefault(rva & ~(PAGE - 1), []).append(
            (kind << 12) | (rva & (PAGE - 1))
        )

    out = bytearray()

    for page, values in sorted(pages.items()):

        if len(values) % 2:
            values = values + [0]

        out += struct.pack("<II", page, 8 + 2 * len(values))

        out += struct.pack(f"<{len(values)}H", *values)

    return bytes(out)


def size_bound(
    entry_count: int,
    image_size: int,
) -> int:
    """
    Upper bound of the table size for this many entries.
    """

    return 2 * entry_count + 12 * (image_size // PAGE + 16)
