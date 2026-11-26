import struct
import unittest

from exceptions import (
    PatchApplyError,
    SectionInjectionError,
)

from operations import (
    DataPatchOperation,
    InstructionPatchOperation,
    classify_bytes,
)

from patchmodel import (
    DataPatch,
    InstructionPatch,
    PatchState,
)

from pe_rebuilder import (
    PERebuilder,
)


def minimal_pe(overlay=b""):
    """
    A PE32+ image with one section and room for more headers.
    """

    image = bytearray(0x400)

    image[:2] = b"MZ"

    struct.pack_into("<I", image, 0x3C, 0x80)

    image[0x80:0x84] = b"PE\0\0"

    file_header = 0x84

    struct.pack_into(
        "<HHIIIHH",
        image,
        file_header,
        0xAA64,     # machine
        1,          # sections
        0, 0, 0,
        0xF0,       # optional header size
        0x22,
    )

    optional = file_header + 20

    struct.pack_into("<H", image, optional, 0x20B)

    struct.pack_into("<I", image, optional + 0x20, 0x1000)
    struct.pack_into("<I", image, optional + 0x24, 0x200)
    struct.pack_into("<I", image, optional + 0x38, 0x2000)
    struct.pack_into("<I", image, optional + 0x3C, 0x400)

    struct.pack_into(
        "<8sIIIIIIHHI",
        image,
        optional + 0xF0,
        b".text",
        0x10,
        0x1000,
        0x200,
        0x400,
        0, 0, 0, 0,
        0x60000020,
    )

    image.extend(b"\x1f\x20\x03\xd5" * 0x80)

    image.extend(overlay)

    return bytes(image)


class ClassifyTests(unittest.TestCase):

    def test_states(self):

        self.assertIs(
            classify_bytes(b"a", b"a", b"b"),
            PatchState.UNPATCHED,
        )

        self.assertIs(
            classify_bytes(b"b", b"a", b"b"),
            PatchState.PATCHED,
        )

        self.assertIs(
            classify_bytes(b"c", b"a", b"b"),
            PatchState.UNKNOWN,
        )


class OperationTests(unittest.TestCase):

    def test_instruction_override(self):

        patch = InstructionPatch(
            rva=0x1000,
            original=b"\x1f\x20\x03\xd5",
            patched=b"\x00\x00\x00\x94",
        )

        image = bytearray(b"\0" * 4 + b"\x1f\x20\x03\xd5")

        op = InstructionPatchOperation(
            patch,
            4,
            rva=0x2000,
            patched=b"\x01\x00\x00\x94",
        )

        self.assertIs(op.analyze(image).state, PatchState.UNPATCHED)

        self.assertIn("0x2000", op.location())

        op.apply(image)

        self.assertEqual(bytes(image[4:]), b"\x01\x00\x00\x94")

        self.assertIs(op.analyze(image).state, PatchState.PATCHED)

    def test_data_offset_override(self):

        patch = DataPatch(
            file_offset=0,
            original=b"\x57",
            patched=b"\x56",
        )

        image = bytearray(b"\0\0\x57")

        op = DataPatchOperation(patch, 2)

        op.apply(image)

        self.assertEqual(bytes(image), b"\0\0\x56")


class RebuilderTests(unittest.TestCase):

    def test_rejects_non_pe(self):

        with self.assertRaises(PatchApplyError):
            PERebuilder(b"not a pe file at all" * 8)

    def test_layout_queries(self):

        rb = PERebuilder(minimal_pe())

        self.assertTrue(rb.is_pe32_plus)

        self.assertEqual(rb.machine, 0xAA64)

        self.assertEqual(rb.rva_to_offset(0x1004), 0x404)

        self.assertEqual(rb.raw_end(), 0x600)

        self.assertEqual(rb.image_end(), 0x2000)

    def test_add_section(self):

        rb = PERebuilder(minimal_pe())

        section = rb.add_section(
            ".patch",
            b"\xAA" * 0x30,
            0x2000,
            0x30,
            0x200,
            0x60000020,
        )

        self.assertEqual(section.raw_offset, 0x600)

        self.assertEqual(section.raw_size, 0x200)

        self.assertEqual(len(rb.sections()), 2)

        self.assertEqual(rb.rva_to_offset(0x2010), 0x610)

        self.assertEqual(len(rb.image), 0x800)

        rb.recalculate_size_of_image()

        self.assertEqual(rb.image_end(), 0x3000)

        rb.recalculate_content_sizes([section])

        self.assertEqual(rb.get_size_of_code(), 0x200)

        with self.assertRaises(SectionInjectionError):
            rb.add_section(
                ".patch", b"", 0x3000, 0, 0, 0x60000020
            )

    def test_add_section_refuses_bad_placement(self):

        rb = PERebuilder(minimal_pe())

        with self.assertRaises(SectionInjectionError):
            rb.add_section(".a", b"x", 0x1000, 1, 0x200, 0)

        with self.assertRaises(SectionInjectionError):
            rb.add_section(".a", b"x", 0x2800, 1, 0x200, 0)

    def test_overlay_must_be_removed_first(self):

        rb = PERebuilder(minimal_pe(overlay=b"CERT" * 4))

        with self.assertRaises(SectionInjectionError):
            rb.add_section(".a", b"x", 0x2000, 1, 0x200, 0)

        self.assertEqual(rb.strip_overlay(), 16)

        rb.add_section(".a", b"x", 0x2000, 1, 0x200, 0)

        rb.set_certificate_table(b"CERT" * 4)

        self.assertEqual(rb.get_data_directory(4), (0x800, 16))

    def test_checksum_is_stable(self):

        rb = PERebuilder(minimal_pe())

        first = rb.compute_pe_checksum()

        # Recomputing over an image that holds its own checksum
        self.assertEqual(rb.compute_pe_checksum(), first)

        rb.write(0x400, b"\0\0\0\0")

        self.assertNotEqual(rb.compute_pe_checksum(), first)


if __name__ == "__main__":
    unittest.main()
