import struct
import unittest

from exceptions import (
    PatchApplyError,
)

import relocs

DIR64 = relocs.IMAGE_REL_BASED_DIR64
HIGHLOW = 3


def blocks(table):
    """
    [(page, [entry words])] of a relocation table.
    """

    found = []

    offset = 0

    while offset < len(table):

        page, size = struct.unpack_from("<II", table, offset)

        count = (size - 8) // 2

        found.append(
            (
                page,
                list(
                    struct.unpack_from(f"<{count}H", table, offset + 8)
                ),
            )
        )

        offset += size

    return found


class ParseTests(unittest.TestCase):

    def test_empty(self):

        self.assertEqual(relocs.parse(b""), [])

        self.assertEqual(relocs.build([]), b"")

    def test_entries_and_padding(self):

        table = struct.pack(
            "<IIHHHH",
            0x5000,
            16,
            (DIR64 << 12) | 0x008,
            (DIR64 << 12) | 0xFF8,
            (HIGHLOW << 12) | 0x010,
            0,                          # padding
        )

        self.assertEqual(
            relocs.parse(table),
            [
                (0x5008, DIR64),
                (0x5FF8, DIR64),
                (0x5010, HIGHLOW),
            ],
        )

    def test_several_blocks(self):

        table = (
            struct.pack("<IIHH", 0x1000, 12, (DIR64 << 12) | 0x10, 0)
            + struct.pack(
                "<IIHH",
                0x9000,
                12,
                (DIR64 << 12) | 0x20,
                (DIR64 << 12) | 0x28,
            )
        )

        self.assertEqual(
            relocs.parse(table),
            [(0x1010, DIR64), (0x9020, DIR64), (0x9028, DIR64)],
        )

    def test_zero_tail_ends_the_table(self):

        table = struct.pack(
            "<IIHH", 0x1000, 12, (DIR64 << 12) | 0x10, 0
        )

        self.assertEqual(
            relocs.parse(table + bytes(16)),
            [(0x1010, DIR64)],
        )

        # Less than a block header left over
        self.assertEqual(
            relocs.parse(table + bytes(4)),
            [(0x1010, DIR64)],
        )

    def test_damaged_table(self):

        # Block larger than the table
        with self.assertRaises(PatchApplyError):
            relocs.parse(struct.pack("<IIHH", 0x1000, 64, 0xA010, 0))

        # Block smaller than its own header
        with self.assertRaises(PatchApplyError):
            relocs.parse(struct.pack("<IIHH", 0x1000, 4, 0xA010, 0))

        # Zero size with a page: not the end marker
        with self.assertRaises(PatchApplyError):
            relocs.parse(struct.pack("<II", 0x1000, 0))


class BuildTests(unittest.TestCase):

    def test_one_block_per_page(self):

        table = relocs.build(
            [
                (0x3008, DIR64),
                (0x1010, DIR64),
                (0x1FF8, DIR64),
                (0x3000, DIR64),
                (0x10000, DIR64),
            ]
        )

        self.assertEqual(
            blocks(table),
            [
                (0x1000, [0xA010, 0xAFF8]),
                (0x3000, [0xA000, 0xA008]),
                (0x10000, [0xA000, 0]),
            ],
        )

    def test_odd_count_is_padded(self):

        table = relocs.build([(0x2000 + 8 * i, DIR64) for i in range(3)])

        self.assertEqual(len(table), 8 + 2 * 4)

        self.assertEqual(
            blocks(table),
            [(0x2000, [0xA000, 0xA008, 0xA010, 0])],
        )

        # Every block is a multiple of 4 bytes
        for entries in (1, 2, 5, 8):

            table = relocs.build(
                [(0x7000 + 8 * i, DIR64) for i in range(entries)]
            )

            self.assertEqual(len(table) % 4, 0, entries)

            self.assertEqual(
                struct.unpack_from("<I", table, 4)[0],
                len(table),
            )

    def test_duplicates_are_dropped(self):

        self.assertEqual(
            relocs.build([(0x1010, DIR64), (0x1010, DIR64)]),
            relocs.build([(0x1010, DIR64)]),
        )

    def test_accepts_any_iterable(self):

        entries = {(0x1010, DIR64), (0x4018, DIR64)}

        self.assertEqual(
            relocs.build(entries),
            relocs.build(sorted(entries)),
        )

    def test_type_is_kept(self):

        table = relocs.build([(0x1004, HIGHLOW), (0x1010, DIR64)])

        self.assertEqual(
            blocks(table),
            [(0x1000, [0x3004, 0xA010])],
        )


class RoundTripTests(unittest.TestCase):

    def test_round_trip(self):

        entries = sorted(
            {
                (page + offset, DIR64)
                for page in (0x1000, 0x2000, 0x1F000, 0x2CF000)
                for offset in (0, 8, 0x7F0, 0xFF8)
            }
            | {(0x5000, DIR64), (0x6008, HIGHLOW)}
        )

        table = relocs.build(entries)

        self.assertEqual(sorted(relocs.parse(table)), entries)

        # Padding does not come back as an entry
        self.assertEqual(len(relocs.parse(table)), len(entries))

        self.assertEqual(relocs.build(relocs.parse(table)), table)

    def test_first_slot_of_a_page_survives(self):
        """
        Offset 0 of a page with type DIR64 is an entry; only type 0 is
        padding.
        """

        table = relocs.build([(0x4000, DIR64)])

        self.assertEqual(relocs.parse(table), [(0x4000, DIR64)])

    def test_size_bound(self):

        for count, image_size in ((0, 0x1000), (7, 0x10000), (3000, 0x300000)):

            # Worst case: entries spread over as many pages as possible
            pages = image_size // relocs.PAGE

            entries = [
                ((i % pages) * relocs.PAGE + 8 * (i // pages), DIR64)
                for i in range(count)
            ]

            self.assertLessEqual(
                len(relocs.build(entries)),
                relocs.size_bound(count, image_size),
            )


if __name__ == "__main__":
    unittest.main()
