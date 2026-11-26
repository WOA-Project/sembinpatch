# Tests of defects found in review of the register renaming and the
# jump table patches:
#
# - a jump table patch that exchanges the code of two groups of cases
#   keeps which cases share their code, so a table that has not got the
#   change must not be taken for one that has;
# - the entries a jump table patch names are checked when it is loaded;
# - a register renaming has to hold over every neighbour that runs in
#   parallel, not only the nearest;
# - a build that already has a patch at its place is said to have it
#   (also where the patch changes more than a constant), and the patch
#   is not written into another function instead;
# - a patched branch has to fit the place it is written to.

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import tests  # noqa: F401  (sets the module path)
from tests import PROJECT

from patchmodel import ResolutionStatus

from tests import test_jump_tables as jtt
from tests import test_registers as rt


REPOSITORY = os.path.dirname(PROJECT)

APPLY = os.path.join(PROJECT, "patch_apply.py")


def exchange():
    """
    Cases 0, 1 and 7 go where case 2 goes and case 2 where they went.
    """

    return {0: 2, 1: 2, 7: 2, 2: 0}


class ExchangedGroupsTests(unittest.TestCase):

    def setUp(self):

        blob, self.dispatch = jtt.switch(jtt.HANDLERS, jtt.CASES)

        self.base = jtt.analysis(blob)

        self.base_table = jtt.jt().dispatch_at(self.base, self.dispatch)

    def build(self, cases=jtt.CASES):

        blob, dispatch = jtt.switch([7, 4, 9, 2], list(cases), padding=5)

        return jtt.analysis(blob), dispatch

    def handler_map(self, an, dispatch, cases):
        """
        translate() of an address map that knows the code of every
        handler: where the base's handler is in this build.
        """

        table = jtt.jt().dispatch_at(an, dispatch)

        mapping = {self.base_table["default_rva"]: table["default_rva"]}

        for handler in set(jtt.CASES):

            mapping[
                self.base_table["targets"][jtt.CASES.index(handler)]
            ] = table["targets"][list(cases).index(handler)]

        return lambda rva, interpolate=True: (
            (mapping[rva], "identical_function", 1.0)
            if rva in mapping
            else None
        )

    def resolve(self, changes, cases=jtt.CASES, evidence=True):

        an, dispatch = self.build(cases)

        patch = jtt.patch_of(self.base, self.dispatch, changes)

        resolver = jtt.resolver(an, dispatch)

        resolver.target.translate = (
            self.handler_map(an, dispatch, cases)
            if evidence
            else lambda rva, interpolate=True: None
        )

        return (
            resolver.resolve_jump_table(patch),
            jtt.jt().dispatch_at(an, dispatch),
            patch,
        )

    def test_patch_keeps_the_grouping(self):

        patch = jtt.patch_of(self.base, self.dispatch, exchange())

        self.assertEqual(patch["partition"], patch["patched_partition"])

        self.assertEqual(
            patch["default_entries"], patch["patched_default_entries"]
        )

    def test_not_taken_for_already_patched(self):

        resolution, _table, _patch = self.resolve(exchange(), evidence=False)

        self.assertIs(resolution.status, ResolutionStatus.NOT_FOUND)

        self.assertIn("looks like one that has not", resolution.message)

        self.assertIsNone(resolution.rva)

    def test_applied_where_the_map_shows_the_original(self):

        resolution, table, _patch = self.resolve(exchange())

        self.assertIs(resolution.status, ResolutionStatus.RESOLVED)

        written = {
            e["index"]: int.from_bytes(bytes.fromhex(e["patched"]), "little")
            for e in resolution.details["entries"]
        }

        self.assertEqual(
            written,
            {
                0: table["values"][2],
                1: table["values"][2],
                7: table["values"][2],
                2: table["values"][0],
            },
        )

        for entry in resolution.details["entries"]:
            self.assertNotEqual(entry["original"], entry["patched"])

    def test_already_patched_where_the_map_shows_the_change(self):

        # The build has the groups exchanged
        cases = [1, 1, 0, 3, 3, 2, 3, 1]

        resolution, _table, _patch = self.resolve(exchange(), cases=cases)

        self.assertIs(resolution.status, ResolutionStatus.ALREADY_PATCHED)

    def test_exchanged_build_without_evidence_is_refused(self):

        cases = [1, 1, 0, 3, 3, 2, 3, 1]

        resolution, _table, _patch = self.resolve(
            exchange(), cases=cases, evidence=False
        )

        self.assertIs(resolution.status, ResolutionStatus.NOT_FOUND)

    def test_part_of_the_change_is_not_all_of_it(self):

        # The patch also sends case 3 (default) to the code of case 5.
        # A build that has only that groups its cases like the patched
        # table, without the exchange.
        changes = dict(exchange())

        changes[3] = 5

        cases = list(jtt.CASES)

        cases[3] = 2

        resolution, _table, patch = self.resolve(changes, cases=cases)

        self.assertNotEqual(patch["partition"], patch["patched_partition"])

        self.assertIs(resolution.status, ResolutionStatus.NOT_FOUND)

        self.assertIn("a part of the patch's change", resolution.message)

        resolution, _table, _patch = self.resolve(
            changes, cases=cases, evidence=False
        )

        self.assertIs(resolution.status, ResolutionStatus.NOT_FOUND)

    def test_entry_that_would_not_change(self):

        # A patch file that names, as the code a case is to join, an
        # entry of its own group
        an, dispatch = self.build()

        patch = jtt.patch_of(self.base, self.dispatch, {3: 2})

        patch["entries"][0]["same_as"] = [4]

        resolver = jtt.resolver(an, dispatch)

        resolver.target.translate = lambda rva, interpolate=True: None

        resolution = resolver.resolve_jump_table(patch)

        self.assertIs(resolution.status, ResolutionStatus.NOT_FOUND)

        self.assertIn("does not describe this switch", resolution.message)


class JumpTableLoaderTests(unittest.TestCase):

    def load(self, patch):

        from patchloader import PatchLoader

        with tempfile.TemporaryDirectory() as work:

            path = os.path.join(work, "patch.json")

            with open(path, "w", encoding="utf-8") as f:
                json.dump({"format_version": 3, "patches": [patch]}, f)

            return PatchLoader().load(path)

    def patch(self, changes=None):

        blob, dispatch = jtt.switch(jtt.HANDLERS, jtt.CASES)

        return jtt.patch_of(jtt.analysis(blob), dispatch, changes or {3: 2})

    def refused(self, patch):

        from exceptions import PatchLoadError

        with self.assertRaises(PatchLoadError):
            self.load(patch)

    def test_consistent_patches_load(self):

        for changes in ({3: 2}, {0: "default"}, exchange(), {3: 2, 6: 2}):

            with self.subTest(changes=changes):

                self.assertEqual(
                    len(self.load(self.patch(changes)).jump_tables), 1
                )

    def test_same_as_out_of_range(self):

        patch = self.patch()

        patch["entries"][0]["same_as"] = [99]

        self.refused(patch)

    def test_same_as_negative(self):

        patch = self.patch()

        patch["entries"][0]["same_as"] = [-3]

        self.refused(patch)

    def test_same_as_not_a_number(self):

        for value in (["2"], [True], [2.0], "2", None):

            patch = self.patch()

            patch["entries"][0]["same_as"] = value

            with self.subTest(value=value):
                self.refused(patch)

    def test_same_as_of_two_groups(self):

        patch = self.patch()

        patch["entries"][0]["same_as"] = [2, 5]

        self.refused(patch)

    def test_same_as_of_the_entrys_own_group(self):

        # Entry 3 goes to the default; so do 4 and 6
        patch = self.patch()

        patch["entries"][0]["same_as"] = [4]

        self.refused(patch)

        patch = self.patch()

        patch["entries"][0]["same_as"] = [3]

        self.refused(patch)

    def test_same_as_contradicts_the_patched_grouping(self):

        # Says case 5's code, while the grouping says case 2's
        patch = self.patch()

        patch["entries"][0]["same_as"] = [5]

        self.refused(patch)

    def test_to_default_contradicts_the_patched_grouping(self):

        patch = self.patch()

        patch["entries"][0]["to_default"] = True

        self.refused(patch)

    def test_entry_that_changes_nothing(self):

        patch = self.patch()

        patch["entries"][0]["patched"] = patch["entries"][0]["original"]

        self.refused(patch)

    def test_entry_named_twice(self):

        patch = self.patch()

        patch["entries"].append(dict(patch["entries"][0]))

        self.refused(patch)

    def test_grouping_of_another_length(self):

        patch = self.patch()

        patch["patched_partition"] = patch["patched_partition"][:-1]

        self.refused(patch)


class JumpTableDispatchLoaderTests(unittest.TestCase):
    """
    The dispatch recorded with a jump table patch has to be that
    table's.
    """

    def setUp(self):

        helper = JumpTableLoaderTests()

        self.load, self.refused = helper.load, helper.refused

        self.patch = helper.patch()

    def test_dispatch_that_leads_to_another_table(self):

        first = self.patch["dispatch"]["instructions"][0]

        first["rva"] = hex(int(first["rva"], 16) + 0x40)

        self.refused(self.patch)

    def test_dispatch_that_does_not_start_with_adr(self):

        first = self.patch["dispatch"]["instructions"][0]

        first["original_bytes"] = first["patched_bytes"] = "1f2003d5"

        self.refused(self.patch)

    def test_dispatch_the_patch_changes(self):

        self.patch["dispatch"]["instructions"][-1]["patched_bytes"] = (
            "1f2003d5"
        )

        self.refused(self.patch)

    def test_dispatch_without_bytes(self):

        self.patch["dispatch"]["instructions"] = [{}]

        self.refused(self.patch)

    def test_entry_outside_the_table(self):

        entry = self.patch["entries"][0]

        entry["rva"] = hex(int(entry["rva"], 16) + 1)

        self.refused(self.patch)


class IncompleteFileTests(unittest.TestCase):

    def image(self, overlay=b""):

        from tests.test_operations import minimal_pe

        return minimal_pe(overlay=overlay)

    def test_whole_file(self):

        from pe_rebuilder import PERebuilder

        self.assertEqual(PERebuilder(self.image()).incomplete(), [])

    def test_section_cut_off(self):

        from pe_rebuilder import PERebuilder

        image = self.image()

        problems = PERebuilder(image[:len(image) - 0x10]).incomplete()

        self.assertEqual(len(problems), 1)

        self.assertIn(".text", problems[0])

    def test_certificate_table_cut_off(self):

        import struct

        from pe_rebuilder import PERebuilder

        image = bytearray(self.image(overlay=b"CERT" * 4))

        rebuilder = PERebuilder(image)

        offset = rebuilder.data_directory_offset + 4 * 8

        # NumberOfRvaAndSizes
        struct.pack_into("<I", image, rebuilder.optional_header + 0x6C, 16)

        struct.pack_into("<II", image, offset, len(image) - 16, 16)

        self.assertEqual(PERebuilder(image).incomplete(), [])

        self.assertIn(
            "certificate table",
            PERebuilder(image[:len(image) - 4]).incomplete()[0],
        )

    def test_headers_cut_off(self):

        from pe_rebuilder import PERebuilder

        self.assertTrue(PERebuilder(self.image()[:0x120]).incomplete())


class AlreadyPatchedConfidenceTests(unittest.TestCase):

    def decide(self, already, minimum=0.6):

        import semantic

        from validator import PatchValidator

        resolver = semantic.SemanticResolver.__new__(
            semantic.SemanticResolver
        )

        resolver.validator = PatchValidator(min_confidence=minimum)

        return resolver._decide(
            "instruction_block", "p", ".text", 0x1000, {}, already
        )

    def test_confident_place(self):

        resolution = self.decide({0x2000: [(0.7, "patched_code_present", 1)]})

        self.assertIs(resolution.status, ResolutionStatus.ALREADY_PATCHED)

        self.assertEqual(resolution.rva, 0x2000)

    def test_place_below_the_limit(self):

        resolution = self.decide(
            {0x2000: [(0.7, "patched_code_present", 1)]}, minimum=0.8
        )

        self.assertIs(resolution.status, ResolutionStatus.LOW_CONFIDENCE)

        self.assertFalse(resolution.resolved)

    def test_two_places_nothing_tells_apart(self):

        resolution = self.decide({
            0x2000: [(0.7, "context_4", 1)],
            0x3000: [(0.7, "context_4", 1)],
        })

        self.assertIs(resolution.status, ResolutionStatus.AMBIGUOUS)

        self.assertFalse(resolution.resolved)


class RenamingOverAllNeighboursTests(unittest.TestCase):

    def setUp(self):

        import patch_apply

        self.pa = patch_apply

    def check(self, build_words, index=3):

        target, instructions = rt.build(build_words)

        patch, block = rt.patch_for(rt.BASE, 3, rt.PATCHED)

        return self.pa.check_replaced_instruction(
            target, patch, instructions[index]["rva"], False, block,
            quiet=True,
        )

    def refused(self, build_words):

        from exceptions import PatchValidationError

        with self.assertRaises(PatchValidationError) as raised:
            self.check(build_words)

        self.assertIn("differently", str(raised.exception))

    def test_real_case_still_applies(self):

        written, renaming = self.check(rt.BUILD)

        self.assertEqual(renaming, {"x21": "x22"})

    def test_counterpart_is_the_same_register_further_away(self):

        # The increment and the compare are on w20 here; two
        # instructions before, x20 of the base is x20 here as well.
        # x21 and x20 of the base cannot both be x20.
        self.refused([
            rt.add_w(21, 21, 1),
            rt.cbnz_x(20, -0x20),
            rt.add_w(20, 20, 1),
            rt.cmp_w(20, 0x17),
            rt.add_x(23, 23, 1),
            rt.b_lo(-0x44),
        ])

    def test_agreeing_neighbour_does_not_hide_a_farther_one(self):

        # The pair next to the place agrees with x21 -> x22; three
        # instructions before, x22 of the base is x22 here too. The
        # code after the place does not run in parallel.
        self.refused([
            rt.add_w(22, 22, 1),
            rt.cbnz_x(20, -0x20),
            rt.add_w(22, 22, 1),
            rt.cmp_w(22, 0x17),
            rt.MOV_X0_X1,
        ])

    def test_disagreement_on_the_other_side(self):

        # Agrees before the place; after it, x21 of the base is x21
        base = rt.BASE + [rt.add_w(21, 21, 2)]

        build_words = [
            rt.add_w(21, 21, 1),
            rt.cbnz_x(20, -0x20),
            rt.add_w(22, 22, 1),
            rt.cmp_w(22, 0x17),
            rt.b_lo(-0x40),
            rt.mov_w(3, 22),
            rt.add_w(21, 21, 2),
        ]

        target, instructions = rt.build(build_words)

        patch, block = rt.patch_for(base, 3, rt.PATCHED)

        from exceptions import PatchValidationError

        with self.assertRaises(PatchValidationError):

            self.pa.check_replaced_instruction(
                target, patch, instructions[3]["rva"], False, block,
                quiet=True,
            )


def b_cond(condition, delta):
    return 0x54000000 | (((delta >> 2) & 0x7FFFF) << 5) | condition


NE, LT = 1, 11


class BranchDestinationTests(unittest.TestCase):
    """
    patch_apply.check_branch_destination
    """

    def setUp(self):

        import patch_apply

        self.pa = patch_apply

    def target(self, words, functions):

        target, instructions = rt.build(words)

        def function_at(rva):

            for start, end in functions:

                if start <= rva < end:
                    return {"start": start, "end": end}

            return None

        target.an.function_at = function_at

        return target, instructions

    def patch(self, original, patched, rva, reference_function="0x1000"):

        from patchmodel import InstructionPatch

        entry = {
            "patched_reference": {
                "kind": "branch",
                "target": {"function_start_rva": reference_function},
            },
        }

        return InstructionPatch(
            rva=rva,
            original=original.to_bytes(4, "little"),
            patched=patched.to_bytes(4, "little"),
            entry=entry,
        )

    def test_same_destination_fits(self):

        # b.ne +0x10 at 0x1004 in the build; the base had it at 0x2000
        target, instructions = self.target(
            [rt.NOP, b_cond(NE, 0x10)] + [rt.NOP] * 6, [(0x1000, 0x1020)]
        )

        patch = self.patch(b_cond(NE, 0x40), b_cond(LT, 0x40), 0x2000)

        self.pa.check_branch_destination(
            target,
            patch,
            0x1004,
            {"function": {"start_rva": "0x1000"}},
            b_cond(LT, 0x10).to_bytes(4, "little"),
        )

    def test_branch_of_the_build_goes_elsewhere(self):

        from exceptions import PatchValidationError

        target, instructions = self.target(
            [rt.NOP, b_cond(NE, 0x10)] + [rt.NOP] * 6, [(0x1000, 0x1020)]
        )

        patch = self.patch(b_cond(NE, 0x40), b_cond(LT, 0x40), 0x2000)

        with self.assertRaises(PatchValidationError) as raised:

            self.pa.check_branch_destination(
                target,
                patch,
                0x1004,
                {"function": {"start_rva": "0x1000"}},
                # Pointed at 0x101c, the build's branch goes to 0x1014
                b_cond(LT, 0x18).to_bytes(4, "little"),
            )

        self.assertIn("to the same place", str(raised.exception))

    def test_branch_would_leave_its_function(self):

        from exceptions import PatchValidationError

        target, instructions = self.target(
            [rt.NOP, rt.cmp_w(1, 2)] + [rt.NOP] * 6,
            [(0x1000, 0x1010), (0x1010, 0x1020)],
        )

        # cmp replaced by a branch that stayed in its function
        patch = self.patch(rt.cmp_w(1, 2), b_cond(LT, 0x40), 0x2000)

        with self.assertRaises(PatchValidationError) as raised:

            self.pa.check_branch_destination(
                target,
                patch,
                0x1004,
                {"function": {"start_rva": "0x1000"}},
                b_cond(LT, 0x10).to_bytes(4, "little"),
            )

        self.assertIn("stays inside its function", str(raised.exception))

        # A branch that left its function in the base may do so here
        patch = self.patch(
            rt.cmp_w(1, 2), b_cond(LT, 0x40), 0x2000, "0x5000"
        )

        self.pa.check_branch_destination(
            target,
            patch,
            0x1004,
            {"function": {"start_rva": "0x1000"}},
            b_cond(LT, 0x10).to_bytes(4, "little"),
        )


EXTRA = os.path.join(REPOSITORY, "otherpatches", "_extra")

PMIC_OLD = os.path.join(EXTRA, "qcpmic8280.oldunmodified.sys")
PMIC_OLD_PATCHED = os.path.join(EXTRA, "qcpmic8350.oldpatched.sys")
PMIC_NEW = os.path.join(EXTRA, "qcpmic8280.newunmodified.sys")
PMIC_NEW_BY_HAND = os.path.join(EXTRA, "qcpmic8350.patchedbyhand.sys")

PATCHGEN = os.path.join(REPOSITORY, "patch_gen", "patchgen.py")


def run(*arguments):

    return subprocess.run(
        [sys.executable, *arguments],
        capture_output=True,
        text=True,
        cwd=PROJECT,
    )


def read(path):

    with open(path, "rb") as f:
        return f.read()


def poke(source, destination, edits):
    """
    A copy of a PE file with the given {rva: bytes} written.
    """

    from tests.verify_output import read_sections

    data = bytearray(read(source))

    sections = read_sections(bytes(data))

    for rva, value in edits.items():

        for s in sections.values():

            if s["virtual_address"] <= rva < (
                s["virtual_address"] + s["raw_size"]
            ):

                offset = s["raw_offset"] + rva - s["virtual_address"]

                data[offset:offset + len(value)] = value

                break

        else:
            raise ValueError(hex(rva))

    with open(destination, "wb") as f:
        f.write(data)


@unittest.skipUnless(
    all(
        os.path.exists(path)
        for path in (PMIC_OLD, PMIC_OLD_PATCHED, PMIC_NEW, PMIC_NEW_BY_HAND)
    ),
    "qcpmic files not present",
)
class PmicAlreadyPatchedTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.work = tempfile.TemporaryDirectory()

        cls.patch = os.path.join(cls.work.name, "qcpmic.patch.json")

        cls.generated = run(PATCHGEN, PMIC_OLD, PMIC_OLD_PATCHED, cls.patch)

    @classmethod
    def tearDownClass(cls):

        cls.work.cleanup()

    def path(self, name):

        return os.path.join(self.work.name, name)

    def test_own_output_is_already_patched(self):

        first = run(APPLY, self.patch, PMIC_NEW, self.path("new.sys"))

        self.assertEqual(first.returncode, 0, first.stdout)

        again = run(
            APPLY, self.patch, self.path("new.sys"), self.path("again.sys")
        )

        self.assertEqual(again.returncode, 0, again.stdout)

        self.assertIn("Already patched   : 7", again.stdout)

        self.assertIn("Nothing to do.", again.stdout)

        self.assertIn("7 code patch(es) are not written", again.stdout)

        self.assertFalse(os.path.exists(self.path("again.sys")))

    def test_port_by_hand_is_already_patched(self):

        result = run(
            APPLY, self.patch, PMIC_NEW_BY_HAND, self.path("hand.sys")
        )

        self.assertEqual(result.returncode, 0, result.stdout)

        self.assertIn("Already patched   : 7", result.stdout)

        self.assertFalse(os.path.exists(self.path("hand.sys")))

    def test_one_edit_already_made_is_not_written_elsewhere(self):

        # The new build with the patch recorded at 0x2171c (b.ne ->
        # b.lt) already made at its place, 0x28a80. The patch was
        # written into another function (0x258b8) instead.
        target = self.path("one.sys")

        poke(PMIC_NEW, target, {0x28A80: bytes.fromhex("eb040054")})

        result = run(APPLY, self.patch, target, self.path("one.out.sys"))

        self.assertEqual(result.returncode, 0, result.stdout)

        self.assertIn("Already patched   : 1", result.stdout)

        self.assertIn("0x28a80  (recorded at 0x2171c", result.stdout)

        # The rest is written: the result is the port by hand
        from tests.verify_output import read_sections

        ours = read(self.path("one.out.sys"))

        by_hand = read(PMIC_NEW_BY_HAND)

        for name, s in read_sections(ours).items():

            start, end = s["raw_offset"], s["raw_offset"] + s["raw_size"]

            self.assertEqual(ours[start:end], by_hand[start:end], name)

    def test_patched_instruction_going_elsewhere_is_not_absent(self):

        # 0x28a80 holds b.lt, as the patch writes, to another place
        # (one instruction further): not code the build lacks, and
        # not left out by --skip-absent
        target = self.path("variant.sys")

        poke(PMIC_NEW, target, {0x28A80: bytes.fromhex("0b050054")})

        for extra in ((), ("--skip-absent",)):

            with self.subTest(extra=extra):

                result = run(
                    APPLY, self.patch, target, self.path("variant.out.sys"),
                    *extra,
                )

                self.assertEqual(result.returncode, 2, result.stdout)

                self.assertIn("another destination or constant", result.stdout)

                self.assertNotIn(
                    "--skip-absent leaves those", result.stdout
                )

                self.assertFalse(
                    os.path.exists(self.path("variant.out.sys"))
                )

    def test_already_patched_is_held_to_the_confidence_limit(self):

        # The place of the edit that is already made is known by the
        # neighbourhood only (0.70): with a higher limit that is not
        # enough for "already patched" either
        target = self.path("one_limit.sys")

        poke(PMIC_NEW, target, {0x28A80: bytes.fromhex("eb040054")})

        result = run(
            APPLY, self.patch, target, self.path("one_limit.out.sys"),
            "--min-confidence", "0.72",
        )

        self.assertEqual(result.returncode, 2, result.stdout)

        self.assertIn("the patched bytes are present at RVA 0x28a80", result.stdout)

        self.assertIn("Already patched   : 0", result.stdout)

    def test_stale_output_is_named(self):

        # A refusal leaves a file that was at the output path alone
        # and says that it is not this run's
        target = self.path("stale_target.sys")

        poke(PMIC_NEW, target, {0x28A80: bytes.fromhex("0b050054")})

        output = self.path("stale.out.sys")

        with open(output, "wb") as f:
            f.write(b"from before")

        result = run(APPLY, self.patch, target, output)

        self.assertEqual(result.returncode, 2, result.stdout)

        self.assertEqual(read(output), b"from before")

        self.assertIn("exists from before", result.stdout)

        # Nothing of the kind after a run that wrote the file
        result = run(APPLY, self.patch, PMIC_NEW, output)

        self.assertEqual(result.returncode, 0, result.stdout)

        self.assertNotIn("exists from before", result.stdout)

    def test_dispatch_of_the_other_table_is_a_load_error(self):

        # The two table patches with their dispatch records exchanged
        with open(self.patch, encoding="utf-8") as f:
            patch = json.load(f)

        tables = [
            p for p in patch["patches"] if p["kind"] == "arm64_jump_table"
        ]

        self.assertEqual(len(tables), 2)

        tables[0]["dispatch"], tables[1]["dispatch"] = (
            tables[1]["dispatch"], tables[0]["dispatch"]
        )

        exchanged = self.path("exchanged.patch.json")

        with open(exchanged, "w", encoding="utf-8") as f:
            json.dump(patch, f)

        result = run(
            APPLY, exchanged, PMIC_NEW, self.path("exchanged.out.sys")
        )

        self.assertEqual(result.returncode, 1, result.stdout)

        self.assertIn("is not that table's", result.stdout)

        self.assertFalse(os.path.exists(self.path("exchanged.out.sys")))

    def test_half_made_block_is_refused(self):

        # Of the four instructions the patch reorders at 0x289c8, the
        # first is already the patched one
        target = self.path("half.sys")

        poke(PMIC_NEW, target, {0x289C8: bytes.fromhex("3fc90071")})

        result = run(APPLY, self.patch, target, self.path("half.out.sys"))

        self.assertEqual(result.returncode, 2, result.stdout)

        self.assertFalse(os.path.exists(self.path("half.out.sys")))

    def test_patched_branch_going_elsewhere_is_not_already_patched(self):

        # 0x299d8 is b.eq as in the patched block, but it still goes
        # where the original went; the compare before it is patched
        target = self.path("branch.sys")

        poke(PMIC_NEW, target, {0x299D4: bytes.fromhex("1fc90071")})

        result = run(APPLY, self.patch, target, self.path("branch.out.sys"))

        self.assertEqual(result.returncode, 2, result.stdout)

        self.assertNotIn("Already patched   : 1", result.stdout)

    def test_exchange_of_two_groups_is_not_dropped(self):

        # The hand patch plus an exchange of entries 0 and 2 of the
        # 4-byte table at 0x9874. On the base itself the map shows
        # the table is the original one and the exchange is made; on
        # the new build nothing shows it, and nothing is written.
        from tests.verify_output import read_sections

        modified = self.path("oldpatched.swap.sys")

        data = read(PMIC_OLD_PATCHED)

        s = read_sections(data)[".text"]

        at = s["raw_offset"] + 0x9874 - s["virtual_address"]

        first, third = data[at:at + 4], data[at + 8:at + 12]

        self.assertNotEqual(first, third)

        poke(PMIC_OLD_PATCHED, modified, {0x9874: third, 0x987C: first})

        patch = self.path("swap.patch.json")

        generated = run(PATCHGEN, PMIC_OLD, modified, patch)

        self.assertEqual(generated.returncode, 0, generated.stdout)

        same = run(
            APPLY, patch, PMIC_OLD, self.path("swap.old.sys"),
            "--force-semantic",
        )

        self.assertEqual(same.returncode, 0, same.stdout)

        ours = read(self.path("swap.old.sys"))

        at_ours = read_sections(ours)[".text"]

        start = at_ours["raw_offset"]

        self.assertEqual(
            ours[start:start + at_ours["raw_size"]],
            read(modified)[start:start + at_ours["raw_size"]],
        )

        other = run(APPLY, patch, PMIC_NEW, self.path("swap.new.sys"))

        self.assertEqual(other.returncode, 2, other.stdout)

        self.assertIn("looks like one that has not", other.stdout)

        self.assertNotIn("Already patched   : 1", other.stdout)

        self.assertFalse(os.path.exists(self.path("swap.new.sys")))


IPCC_PATCH = os.path.join(REPOSITORY, "otherpatches", "IPCC", "patch.json")

IPCC_BUILD = os.path.join(
    REPOSITORY, "otherpatches", "_new", "ipcc", "qcipcc8280.sys"
)


@unittest.skipUnless(
    os.path.exists(IPCC_PATCH) and os.path.exists(IPCC_BUILD),
    "qcipcc files not present",
)
class IpccAlreadyPatchedTests(unittest.TestCase):

    def test_own_output_is_already_patched(self):

        # One of the three is the patched instruction with this
        # build's register (cmp w22, #0x11 for cmp w21, #0x11)
        with tempfile.TemporaryDirectory() as work:

            output = os.path.join(work, "out.sys")

            first = run(APPLY, IPCC_PATCH, IPCC_BUILD, output)

            self.assertEqual(first.returncode, 0, first.stdout)

            again = run(
                APPLY, IPCC_PATCH, output, os.path.join(work, "again.sys")
            )

            self.assertEqual(again.returncode, 0, again.stdout)

            self.assertIn("Already patched   : 3", again.stdout)

            self.assertIn("Nothing to do.", again.stdout)

    def test_patched_bytes_on_the_other_variable(self):

        # cmp w21, #0x11 at the place: the patch's own bytes, pasted
        # into a build whose outer counter is w22 (the increment
        # before it is add w22, w22, #1). Not "already patched".
        with tempfile.TemporaryDirectory() as work:

            target = os.path.join(work, "target.sys")

            poke(IPCC_BUILD, target, {0x38E8: bytes.fromhex("bf460071")})

            result = run(
                APPLY, IPCC_PATCH, target, os.path.join(work, "out.sys")
            )

            self.assertEqual(result.returncode, 2, result.stdout)

            self.assertIn("Already patched   : 0", result.stdout)

            self.assertFalse(os.path.exists(os.path.join(work, "out.sys")))

    def test_original_bytes_on_the_other_variable(self):

        # cmp w21, #0x17 at the place: the base's own instruction,
        # which in this build compares the inner counter
        with tempfile.TemporaryDirectory() as work:

            target = os.path.join(work, "target.sys")

            poke(IPCC_BUILD, target, {0x38E8: bytes.fromhex("bf5e0071")})

            result = run(
                APPLY, IPCC_PATCH, target, os.path.join(work, "out.sys")
            )

            self.assertEqual(result.returncode, 2, result.stdout)

            self.assertIn("for another variable", result.stdout)

            self.assertFalse(os.path.exists(os.path.join(work, "out.sys")))

    def test_renaming_on_one_neighbour_is_refused(self):

        # The pair on w25, and the code four instructions before the
        # place changed, so that only the increment runs in parallel
        with tempfile.TemporaryDirectory() as work:

            target = os.path.join(work, "target.sys")

            poke(IPCC_BUILD, target, {
                0x38D8: bytes.fromhex("94fe4193"),
                0x38E4: bytes.fromhex("39070011"),
                0x38E8: bytes.fromhex("3f5f0071"),
            })

            result = run(
                APPLY, IPCC_PATCH, target, os.path.join(work, "out.sys")
            )

            self.assertEqual(result.returncode, 2, result.stdout)

            self.assertIn("only one instruction", result.stdout)

    def test_cut_off_file_is_a_load_error(self):

        with tempfile.TemporaryDirectory() as work:

            target = os.path.join(work, "target.sys")

            data = read(IPCC_BUILD)

            with open(target, "wb") as f:
                f.write(data[:len(data) * 70 // 100])

            result = run(
                APPLY, IPCC_PATCH, target, os.path.join(work, "out.sys")
            )

            self.assertEqual(result.returncode, 1, result.stdout)

            self.assertIn("not a whole PE file", result.stdout)

            self.assertFalse(os.path.exists(os.path.join(work, "out.sys")))

    def test_other_constant_is_not_already_patched(self):

        # cmp w22, #0x12 at the place: neither the original nor the
        # patched instruction
        with tempfile.TemporaryDirectory() as work:

            target = os.path.join(work, "target.sys")

            poke(IPCC_BUILD, target, {0x38E8: bytes.fromhex("df4a0071")})

            result = run(
                APPLY, IPCC_PATCH, target, os.path.join(work, "out.sys")
            )

            self.assertEqual(result.returncode, 2, result.stdout)

            self.assertFalse(os.path.exists(os.path.join(work, "out.sys")))


if __name__ == "__main__":
    unittest.main()
