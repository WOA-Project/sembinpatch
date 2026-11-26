# End-to-end tests against the real driver pairs.
#
# EndToEndTests needs original.sys, official_patched.sys and patch.json
# next to patch_apply.py (the working copies of the 8150 pair).
#
# The pair tests (Pair8150Tests, Pair8350Tests) and VerifierTests use
# the generated patches in ../patches and the official patched drivers
# in ../patchedPEPS.
#
# Each class is skipped when its files are absent.

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from tests import PROJECT
from tests.verify_output import read_sections, verify_output


ORIGINAL = os.path.join(PROJECT, "original.sys")
OFFICIAL = os.path.join(PROJECT, "official_patched.sys")
PATCH = os.path.join(PROJECT, "patch.json")

HAVE_FILES = all(
    os.path.exists(path)
    for path in (ORIGINAL, OFFICIAL, PATCH)
)

NOP = bytes.fromhex("1f2003d5")


def read(path):

    with open(path, "rb") as f:
        return f.read()


@unittest.skipUnless(HAVE_FILES, "driver files not present")
class EndToEndTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.directory = tempfile.mkdtemp(prefix="patch_apply_test_")

        with open(PATCH, "r", encoding="utf-8") as f:
            cls.patch = json.load(f)

    @classmethod
    def tearDownClass(cls):

        shutil.rmtree(cls.directory, ignore_errors=True)

    def path(self, name):
        return os.path.join(self.directory, name)

    def run_apply(self, source, output, *options):

        result = subprocess.run(
            [
                sys.executable,
                os.path.join(PROJECT, "patch_apply.py"),
                PATCH,
                source,
                output,
                *options,
            ],
            capture_output=True,
            text=True,
            cwd=PROJECT,
        )

        return result

    def assert_verified(self, output, **kwargs):

        checked, problems = verify_output(output, PATCH, **kwargs)

        self.assertGreater(checked, 100)

        self.assertEqual(problems, [])

    def assert_sections_match_official(self, output):

        ours = read(output)
        official = read(OFFICIAL)

        ours_sections = read_sections(ours)
        official_sections = without_holes(read_sections(official))

        self.assertEqual(ours_sections, official_sections)

        for name, s in official_sections.items():

            start, size = s["raw_offset"], s["raw_size"]

            self.assertEqual(
                ours[start:start + size],
                official[start:start + size],
                f"section {name} differs from the official build",
            )

    def report(self, path):

        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    #
    # Exact mode
    #

    def test_exact_is_byte_identical(self):

        output = self.path("exact.sys")

        result = self.run_apply(ORIGINAL, output)

        self.assertEqual(result.returncode, 0, result.stdout)

        self.assertIn("Mode: exact", result.stdout)

        self.assertEqual(read(output), read(OFFICIAL))

        self.assertFalse(os.path.exists(output + ".tmp"))

        self.assert_verified(output)

    def test_patched_input_is_left_alone(self):

        output = self.path("again.sys")

        result = self.run_apply(OFFICIAL, output)

        self.assertEqual(result.returncode, 0, result.stdout)

        self.assertIn("already the patched binary", result.stdout)

        self.assertFalse(os.path.exists(output))

    def test_dry_run_writes_nothing(self):

        output = self.path("dry.sys")

        result = self.run_apply(ORIGINAL, output, "--dry-run")

        self.assertEqual(result.returncode, 0, result.stdout)

        self.assertIn("READY TO PATCH", result.stdout)

        self.assertFalse(os.path.exists(output))

    def test_not_a_pe(self):

        source = self.path("garbage.bin")

        with open(source, "wb") as f:
            f.write(b"garbage" * 100)

        result = self.run_apply(source, self.path("garbage.out"))

        self.assertNotEqual(result.returncode, 0)

        self.assertIn("Not a PE file", result.stdout)

    #
    # Semantic mode on the original binary: no address is taken from
    # the patch file, so everything found must be where it really is.
    #

    def test_semantic_finds_every_patch(self):

        output = self.path("semantic.sys")
        report_path = self.path("semantic.json")

        result = self.run_apply(
            ORIGINAL,
            output,
            "--force-semantic",
            "--report",
            report_path,
        )

        self.assertEqual(result.returncode, 0, result.stdout)

        report = self.report(report_path)

        summary = report["summary"]

        self.assertEqual(summary["ambiguous"], 0)
        self.assertEqual(summary["low_confidence"], 0)
        self.assertEqual(summary["not_found"], 0)
        self.assertEqual(summary["moved"], 0)

        for resolution in report["resolutions"]:

            if resolution["status"] == "resolved":

                self.assertEqual(
                    resolution["rva"],
                    resolution["recorded_rva"],
                    resolution["patch_id"],
                )

        self.assert_sections_match_official(output)

        self.assert_verified(output)

        #
        # Unsigned: no overlay, empty security directory
        #

        data = read(output)

        sections = read_sections(data)

        self.assertEqual(
            len(data),
            max(
                s["raw_offset"] + s["raw_size"]
                for s in sections.values()
            ),
        )

        pe = struct.unpack_from("<I", data, 0x3C)[0]

        self.assertEqual(
            struct.unpack_from(
                "<II", data, pe + 4 + 20 + 0x70 + 4 * 8
            ),
            (0, 0),
        )

    #
    # Injected sections at other addresses
    #

    def test_repacked_sections(self):

        output = self.path("repack.sys")

        result = self.run_apply(
            ORIGINAL, output, "--force-semantic", "--repack"
        )

        self.assertEqual(result.returncode, 0, result.stdout)

        sections = read_sections(read(output))

        recorded = {
            p["section"]: p["virtual_address"]
            for p in self.patch["patches"]
            if p["kind"] == "section_add"
        }

        self.assertNotEqual(
            {
                name: sections[name]["virtual_address"]
                for name in recorded
            },
            recorded,
        )

        self.assert_verified(output)

    def test_far_sections_widen_adr(self):

        output = self.path("far.sys")

        result = self.run_apply(
            ORIGINAL,
            output,
            "--force-semantic",
            "--min-section-rva",
            "0x400000",
        )

        self.assertEqual(result.returncode, 0, result.stdout)

        sections = read_sections(read(output))

        self.assertGreaterEqual(
            min(
                sections[s["section"]]["virtual_address"]
                for s in self.patch["injection"]["sections"]
            ),
            0x400000,
        )

        self.assert_verified(output)

    def test_unreachable_sections_are_refused(self):

        output = self.path("unreachable.sys")

        result = self.run_apply(
            ORIGINAL,
            output,
            "--force-semantic",
            "--min-section-rva",
            "0x9000000",
        )

        self.assertNotEqual(result.returncode, 0)

        self.assertIn("out of range", result.stdout)

        self.assertFalse(os.path.exists(output))

    #
    # A target that is not the original binary
    #

    def modified_target(self, name, edits):
        """
        Copy of the original with instructions replaced by NOP at the
        given RVAs.
        """

        data = bytearray(read(ORIGINAL))

        sections = read_sections(data)

        for rva in edits:

            for s in sections.values():

                start = s["virtual_address"]

                if start <= rva < start + s["raw_size"]:

                    offset = s["raw_offset"] + rva - start

                    data[offset:offset + 4] = NOP

        path = self.path(name)

        with open(path, "wb") as f:
            f.write(data)

        return path

    def test_changed_function_is_still_found(self):
        """
        One instruction of a patched function, far from the patch, is
        different. Its fingerprint no longer matches, so the block has
        to be found by its surroundings and call graph.
        """

        block = next(
            p
            for p in self.patch["patches"]
            if p["kind"] == "arm64_instruction_block"
            and int(p["instructions"][0]["function"]["offset"], 16)
            > 0x200
        )

        function_start = int(block["function"]["start_rva"], 16)

        # Third instruction of the function: part of the prologue,
        # hundreds of bytes away from the patch
        source = self.modified_target(
            "changed.sys",
            [function_start + 8],
        )

        output = self.path("changed.out")
        report_path = self.path("changed.json")

        result = self.run_apply(
            source, output, "--report", report_path
        )

        self.assertEqual(result.returncode, 0, result.stdout)

        self.assertIn("Mode: semantic", result.stdout)

        report = self.report(report_path)

        self.assertEqual(report["summary"]["not_found"], 0)
        self.assertEqual(report["summary"]["ambiguous"], 0)
        self.assertEqual(report["summary"]["low_confidence"], 0)

        resolution = next(
            r
            for r in report["resolutions"]
            if r["patch_id"] == block["semantic_patch_id"]
        )

        self.assertEqual(resolution["status"], "resolved")

        self.assertEqual(resolution["rva"], block["start_rva"])

        self.assertNotIn(
            "function_fingerprint",
            resolution["methods"],
        )

        self.assert_verified(output)

    def test_other_driver_is_refused(self):
        """
        The driver of another platform is not a build of the patched
        one: refused as soon as the functions were compared, before
        any patch is looked for.
        """

        other = os.path.join(
            os.path.dirname(PROJECT),
            "patches",
            "qcpep8350.patch.original.sys",
        )

        if not os.path.exists(other):
            self.skipTest("the qcpep8350 original is not there")

        output = self.path("other.out")

        result = self.run_apply(other, output)

        self.assertEqual(result.returncode, 2, result.stdout)

        self.assertIn("not a build of the driver", result.stdout)

        self.assertNotIn("Semantic Resolution", result.stdout)

        self.assertFalse(os.path.exists(output))

    def test_missing_patch_site_is_refused(self):
        """
        The instruction a patch replaces is gone. Nothing may be
        written.
        """

        block = next(
            p
            for p in self.patch["patches"]
            if p["kind"] == "arm64_instruction_block"
            and p["instructions"][0]["original_bytes"] != NOP.hex()
        )

        source = self.modified_target(
            "missing.sys",
            [int(block["start_rva"], 16)],
        )

        output = self.path("missing.out")

        result = self.run_apply(source, output)

        self.assertEqual(result.returncode, 2, result.stdout)

        self.assertIn("could not be located", result.stdout)

        self.assertIn(block["semantic_patch_id"], result.stdout)

        self.assertFalse(os.path.exists(output))


#
# Both driver pairs: the patch applied to the binary it was made from,
# once in exact mode and once with every location searched.
#

ROOT = os.path.dirname(PROJECT)

PATCHES = os.path.join(ROOT, "patches")

OFFICIAL_DRIVERS = os.path.join(ROOT, "patchedPEPS")

DIRECTORY_EXCEPTION = 3
DIRECTORY_SECURITY = 4
DIRECTORY_BASERELOC = 5

REL_DIR64 = 10


def base_relocations(path):
    """
    {(rva, type)} of the base relocation table, read with pefile.
    Padding entries (type 0) are left out.
    """

    import pefile

    pe = pefile.PE(path, fast_load=True)

    try:

        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]
            ]
        )

        return {
            (entry.rva, entry.type)
            for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", [])
            for entry in block.entries
            if entry.type != 0
        }

    finally:

        pe.close()


def without_holes(sections, alignment=0x1000):
    """
    The section headers as semantic mode writes them: a section that
    ends before the page its successor starts on is extended up to
    it (pe_rebuilder.close_virtual_gaps).
    """

    ordered = sorted(
        sections.items(),
        key=lambda item: item[1]["virtual_address"],
    )

    result = {name: dict(section) for name, section in sections.items()}

    for (name, section), (_, following) in zip(ordered, ordered[1:]):

        end = section["virtual_address"] + section["virtual_size"]

        end = (end + alignment - 1) // alignment * alignment

        if end < following["virtual_address"]:

            result[name]["virtual_size"] = (
                following["virtual_address"] - section["virtual_address"]
            )

    return result


def section_bytes(data, section):

    start = section["raw_offset"]

    return data[start:start + section["raw_size"]]


def data_directory(data, index):
    """
    (rva, size) of a data directory of a PE32+ image.
    """

    pe = struct.unpack_from("<I", data, 0x3C)[0]

    return struct.unpack_from(
        "<II", data, pe + 4 + 20 + 0x70 + index * 8
    )


class PairTests:
    """
    Mixin; a subclass names the pair.
    """

    NAME = None

    # Sections of the semantic output that legitimately differ from
    # the official build
    REBUILT_SECTIONS = ()

    @classmethod
    def setUpClass(cls):

        cls.patch_path = os.path.join(
            PATCHES, f"{cls.NAME}.patch.json"
        )

        cls.original_path = os.path.join(
            PATCHES, f"{cls.NAME}.patch.original.sys"
        )

        cls.official_path = os.path.join(
            OFFICIAL_DRIVERS, f"{cls.NAME}.sys"
        )

        for path in (
            cls.patch_path,
            cls.original_path,
            cls.official_path,
        ):

            if not os.path.exists(path):

                raise unittest.SkipTest(
                    f"{os.path.relpath(path, ROOT)} not present"
                )

        cls.directory = tempfile.mkdtemp(
            prefix=f"patch_apply_{cls.NAME}_"
        )

        cls.addClassCleanup(
            shutil.rmtree, cls.directory, ignore_errors=True
        )

        with open(cls.patch_path, "r", encoding="utf-8") as f:
            cls.patch = json.load(f)

        cls.exact_path = os.path.join(cls.directory, "exact.sys")

        cls.semantic_path = os.path.join(cls.directory, "semantic.sys")

        cls.report_path = os.path.join(cls.directory, "semantic.json")

        cls.exact = cls.apply(cls.original_path, cls.exact_path)

        cls.semantic = cls.apply(
            cls.original_path,
            cls.semantic_path,
            "--force-semantic",
            "--report",
            cls.report_path,
        )

        cls.official = read(cls.official_path)

    @classmethod
    def apply(cls, source, output, *options):

        return subprocess.run(
            [
                sys.executable,
                os.path.join(PROJECT, "patch_apply.py"),
                cls.patch_path,
                source,
                output,
                *options,
            ],
            capture_output=True,
            text=True,
            cwd=PROJECT,
        )

    def assert_verified(self, output):

        checked, problems = verify_output(output, self.patch_path)

        self.assertGreater(checked, 100)

        self.assertEqual(problems, [])

    def semantic_output(self):

        self.assertEqual(
            self.semantic.returncode, 0, self.semantic.stdout
        )

        return read(self.semantic_path)

    #
    # Exact mode
    #

    def test_exact_is_byte_identical(self):

        self.assertEqual(self.exact.returncode, 0, self.exact.stdout)

        self.assertIn("Mode: exact", self.exact.stdout)

        # Compared by digest: a failure would otherwise print both files
        self.assertEqual(
            hashlib.sha256(read(self.exact_path)).hexdigest(),
            hashlib.sha256(self.official).hexdigest(),
        )

        self.assertEqual(
            hashlib.sha256(self.official).hexdigest(),
            self.patch["analysis"]["modified_sha256"],
        )

        self.assertFalse(os.path.exists(self.exact_path + ".tmp"))

    def test_exact_output_verifies(self):

        self.assertEqual(self.exact.returncode, 0, self.exact.stdout)

        self.assert_verified(self.exact_path)

    #
    # Semantic mode
    #

    def test_semantic_finds_every_patch(self):

        self.assertEqual(
            self.semantic.returncode, 0, self.semantic.stdout
        )

        self.assertIn("Mode: semantic", self.semantic.stdout)

        with open(self.report_path, "r", encoding="utf-8") as f:
            report = json.load(f)

        summary = report["summary"]

        self.assertEqual(summary["ambiguous"], 0)
        self.assertEqual(summary["low_confidence"], 0)
        self.assertEqual(summary["not_found"], 0)
        self.assertEqual(summary["moved"], 0)

        self.assertGreater(summary["resolved"], 0)

        # The target is the original: everything is where the patch
        # recorded it
        for resolution in report["resolutions"]:

            if resolution["status"] == "resolved":

                self.assertEqual(
                    resolution["rva"],
                    resolution["recorded_rva"],
                    resolution["patch_id"],
                )

    def test_semantic_sections_match_official(self):

        ours = self.semantic_output()

        ours_sections = read_sections(ours)

        official_sections = without_holes(read_sections(self.official))

        self.assertEqual(
            list(ours_sections),
            list(official_sections),
        )

        compared = 0

        for name, section in official_sections.items():

            if name in self.REBUILT_SECTIONS:
                continue

            self.assertEqual(
                ours_sections[name],
                section,
                f"header of section {name}",
            )

            self.assertTrue(
                section_bytes(ours, ours_sections[name])
                == section_bytes(self.official, section),
                f"section {name} differs from the official build",
            )

            compared += 1

        self.assertGreater(compared, 0)

    def test_semantic_relocations_match_official(self):

        self.semantic_output()

        ours = base_relocations(self.semantic_path)

        official = base_relocations(self.official_path)

        self.assertGreater(len(official), 0)

        self.assertEqual(
            (sorted(ours - official), sorted(official - ours)),
            ([], []),
        )

    def test_semantic_output_verifies(self):

        self.semantic_output()

        self.assert_verified(self.semantic_path)

    def test_semantic_output_is_unsigned(self):

        data = self.semantic_output()

        sections = read_sections(data)

        # No overlay
        self.assertEqual(
            len(data),
            max(
                s["raw_offset"] + s["raw_size"]
                for s in sections.values()
            ),
        )

        self.assertEqual(
            data_directory(data, DIRECTORY_SECURITY),
            (0, 0),
        )

        self.assertIn("must be signed again", self.semantic.stdout)


class Pair8150Tests(PairTests, unittest.TestCase):

    NAME = "qcpep8150"

    def test_relocation_table_is_untouched(self):
        """
        This patch adds no absolute pointer.
        """

        self.assertEqual(self.patch["injection"]["relocations"], [])

        self.assertNotIn(
            "Relocation table rebuilt", self.semantic.stdout
        )

        self.assertEqual(
            data_directory(self.semantic_output(), DIRECTORY_BASERELOC),
            data_directory(self.official, DIRECTORY_BASERELOC),
        )


class Pair8350Tests(PairTests, unittest.TestCase):

    NAME = "qcpep8350"

    # Ends with the relocation table, which is generated again
    REBUILT_SECTIONS = (".pepres",)

    def test_added_section_matches_up_to_the_relocation_table(self):

        ours = self.semantic_output()

        recorded = self.patch["relocation_table"]

        self.assertEqual(recorded["section"], ".pepres")

        self.assertTrue(recorded["at_end"])

        size = recorded["section_offset"]

        ours_section = read_sections(ours)[".pepres"]

        official_section = read_sections(self.official)[".pepres"]

        self.assertEqual(
            ours_section["virtual_address"],
            official_section["virtual_address"],
        )

        self.assertTrue(
            section_bytes(ours, ours_section)[:size]
            == section_bytes(self.official, official_section)[:size],
            ".pepres differs from the official build before the "
            "relocation table",
        )

    def test_relocation_table_is_in_the_added_section(self):

        data = self.semantic_output()

        self.assertIn("Relocation table rebuilt", self.semantic.stdout)

        section = read_sections(data)[".pepres"]

        rva, size = data_directory(data, DIRECTORY_BASERELOC)

        self.assertEqual(
            rva,
            section["virtual_address"]
            + self.patch["relocation_table"]["section_offset"],
        )

        self.assertEqual(
            rva + size,
            section["virtual_address"] + section["virtual_size"],
        )

    def test_added_pointers_are_relocated(self):

        data = self.semantic_output()

        relocations = self.patch["injection"]["relocations"]

        self.assertGreater(len(relocations), 0)

        table = base_relocations(self.semantic_path)

        base = read_sections(data)[".pepres"]["virtual_address"]

        missing = [
            r["section_offset"]
            for r in relocations
            if (base + int(r["section_offset"], 16), REL_DIR64)
            not in table
        ]

        self.assertEqual(missing, [])


#
# The checker itself: it has to notice damage.
#

OFFICIAL_8350 = os.path.join(OFFICIAL_DRIVERS, "qcpep8350.sys")

PATCH_8350 = os.path.join(PATCHES, "qcpep8350.patch.json")


@unittest.skipUnless(
    os.path.exists(OFFICIAL_8350) and os.path.exists(PATCH_8350),
    "8350 driver files not present",
)
class VerifierTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.directory = tempfile.mkdtemp(prefix="patch_apply_verify_")

        cls.addClassCleanup(
            shutil.rmtree, cls.directory, ignore_errors=True
        )

        cls.data = read(OFFICIAL_8350)

        cls.sections = read_sections(cls.data)

        cls.pe = struct.unpack_from("<I", cls.data, 0x3C)[0]

        cls.size_of_image = struct.unpack_from(
            "<I", cls.data, cls.pe + 4 + 20 + 0x38
        )[0]

        with open(PATCH_8350, "r", encoding="utf-8") as f:
            cls.relocations = json.load(f)["injection"]["relocations"]

    def offset(self, rva):

        for s in self.sections.values():

            start = s["virtual_address"]

            if start <= rva < start + s["raw_size"]:
                return s["raw_offset"] + rva - start

        self.fail(f"RVA {rva:#x} is not in the file")

    def problems(self, edit):

        data = bytearray(self.data)

        edit(data)

        path = os.path.join(self.directory, "damaged.sys")

        with open(path, "wb") as f:
            f.write(data)

        return verify_output(path, PATCH_8350)[1]

    def added_slot(self):

        relocation = self.relocations[len(self.relocations) // 2]

        return (
            self.sections[relocation["section"]]["virtual_address"]
            + int(relocation["section_offset"], 16)
        )

    def table_entry(self, slot):
        """
        File offset of the relocation table entry of a slot.
        """

        rva, size = data_directory(self.data, DIRECTORY_BASERELOC)

        table = self.offset(rva)

        position = 0

        while position < size:

            page, block = struct.unpack_from(
                "<II", self.data, table + position
            )

            for i in range(position + 8, position + block, 2):

                value = struct.unpack_from(
                    "<H", self.data, table + i
                )[0]

                if value >> 12 and page + (value & 0xFFF) == slot:
                    return table + i

            position += block

        self.fail(f"{slot:#x} is not relocated in the official build")

    def test_official_build_passes(self):

        checked, problems = verify_output(OFFICIAL_8350, PATCH_8350)

        self.assertEqual(problems, [])

        self.assertGreater(checked, len(self.relocations))

    def test_missing_relocation(self):

        entry = self.table_entry(self.added_slot())

        def edit(data):
            data[entry:entry + 2] = b"\0\0"

        problems = self.problems(edit)

        self.assertEqual(len(problems), 1, problems)

        self.assertIn(f"{self.added_slot():#x}", problems[0])

        self.assertIn("not in the relocation table", problems[0])

    def test_wrong_pointer(self):

        offset = self.offset(self.added_slot())

        def edit(data):

            value = struct.unpack_from("<Q", data, offset)[0]

            struct.pack_into("<Q", data, offset, value + 8)

        problems = self.problems(edit)

        self.assertEqual(len(problems), 1, problems)

        self.assertIn(f"{self.added_slot():#x}", problems[0])

        self.assertIn("expected", problems[0])

    def test_pointer_outside_the_image(self):

        offset = self.offset(self.added_slot())

        def edit(data):
            struct.pack_into("<Q", data, offset, 0)

        problems = self.problems(edit)

        self.assertTrue(
            any("not an address of the image" in p for p in problems),
            problems,
        )

    def test_slot_outside_the_file(self):

        rva, _size = data_directory(self.data, DIRECTORY_BASERELOC)

        table = self.offset(rva)

        def edit(data):
            # Page of the first block: past every section
            struct.pack_into("<I", data, table, self.size_of_image)

        problems = self.problems(edit)

        self.assertTrue(
            any("not inside the raw data" in p for p in problems),
            problems,
        )

    def test_damaged_relocation_table(self):

        rva, _size = data_directory(self.data, DIRECTORY_BASERELOC)

        table = self.offset(rva)

        def edit(data):
            # Size of the first block
            struct.pack_into("<I", data, table + 4, 6)

        problems = self.problems(edit)

        self.assertTrue(
            any("relocation table: block" in p for p in problems),
            problems,
        )

    def test_unsorted_exception_directory(self):

        rva, size = data_directory(self.data, DIRECTORY_EXCEPTION)

        self.assertGreater(size, 16)

        table = self.offset(rva)

        def edit(data):

            first = bytes(data[table:table + 8])

            data[table:table + 8] = data[table + 8:table + 16]

            data[table + 8:table + 16] = first

        problems = self.problems(edit)

        self.assertEqual(len(problems), 1, problems)

        self.assertIn("exception directory is not sorted", problems[0])

    def test_exception_directory_outside_sections(self):

        directory = self.pe + 4 + 20 + 0x70 + DIRECTORY_EXCEPTION * 8

        def edit(data):
            struct.pack_into("<I", data, directory, self.size_of_image)

        problems = self.problems(edit)

        self.assertTrue(
            any(
                "exception directory" in p
                and "not inside a section" in p
                for p in problems
            ),
            problems,
        )


class ImageMappingTests(unittest.TestCase):
    """
    Semantic output has no holes between its sections, which Windows
    requires to map a file as an image.
    """

    def test_sections_are_contiguous(self):

        import tempfile

        with tempfile.TemporaryDirectory() as work:

            output = os.path.join(work, "out.sys")

            result = subprocess.run(
                [
                    sys.executable,
                    os.path.join(PROJECT, "patch_apply.py"),
                    PATCH,
                    ORIGINAL,
                    output,
                    "--force-semantic",
                ],
                capture_output=True,
                text=True,
                cwd=PROJECT,
            )

            self.assertEqual(result.returncode, 0, result.stdout)

            sections = read_sections(read(output))

        self.assertEqual(sections, without_holes(sections))

        ordered = sorted(
            sections.values(),
            key=lambda section: section["virtual_address"],
        )

        for section, following in zip(ordered, ordered[1:]):

            end = section["virtual_address"] + section["virtual_size"]

            self.assertEqual(
                (end + 0xFFF) // 0x1000 * 0x1000,
                following["virtual_address"],
            )


if __name__ == "__main__":
    unittest.main()
