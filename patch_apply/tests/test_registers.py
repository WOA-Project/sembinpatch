# Tests of the register renaming of a patched instruction
# (arm64.transplant_registers, patch_apply.rename_registers).
#
# Found with the qcipcc driver: the 8280 build keeps the two counters
# of a loop in each other's registers, so the statement the patch
# changes ("cmp w21, #0x17" -> "#0x11") is "cmp w22, #0x17" there. The
# patch only changes the constant, which can be changed in the build's
# own instruction.

import hashlib
import os
import subprocess
import sys
import tempfile
import types
import unittest

import tests  # noqa: F401  (sets the module path)
from tests import PROJECT

import arm64


def word(value):
    return (value & 0xFFFFFFFF).to_bytes(4, "little").hex()


def add_w(rd, rn, imm):
    return 0x11000000 | (imm << 10) | (rn << 5) | rd


def cmp_w(rn, imm):
    return 0x7100001F | (imm << 10) | (rn << 5)


def add_x(rd, rn, imm):
    return 0x91000000 | (imm << 10) | (rn << 5) | rd


def cbnz_x(rt, delta):
    return 0xB5000000 | (((delta >> 2) & 0x7FFFF) << 5) | rt


def mov_w(rd, rm):
    return 0x2A0003E0 | (rm << 16) | rd


def b_lo(delta):
    return 0x54000003 | (((delta >> 2) & 0x7FFFF) << 5)


MOV_X0_X1 = 0xAA0103E0
NOP = 0xD503201F


class TransplantTests(unittest.TestCase):

    def test_compare(self):

        # cmp w21, #0x17 -> #0x11, found cmp w22, #0x17
        written, renaming = arm64.transplant_registers(
            0x71005EBF, 0x710046BF, 0x71005EDF
        )

        self.assertEqual(written, 0x710046DF)
        self.assertEqual(renaming, {31: 31, 21: 22})

    def test_each_class(self):

        cases = (
            # add w0, w1, #4 -> #8 ; found add w5, w6, #4
            (0x11001020, 0x11002020, 0x110010C5, 0x110020C5),
            # and w0, w1, #0xff -> #0xf ; found and w2, w3, #0xff
            (0x12001C20, 0x12000C20, 0x12001C62, 0x12000C62),
            # mov w23, #0x17 -> #0x11 ; found mov w25, #0x17
            (0x528002F7, 0x52800237, 0x528002F9, 0x52800239),
            # lsl w0, w1, #4 -> #5 (ubfm) ; found lsl w4, w5, ...
            (0x531C6C20, 0x531B6820, 0x531C6CA4, 0x531B68A4),
            # ldr x0, [x19, #8] -> #16 ; found ldr x0, [x20, #8]
            (0xF9400660, 0xF9400A60, 0xF9400680, 0xF9400A80),
            # stp x0, x1, [x19, #16] -> #32 ; found stp x2, x3, [x20, #16]
            (0xA9010660, 0xA9020660, 0xA9010E82, 0xA9020E82),
            # ccmp w1, #2, #0, ne -> #3 ; found ccmp w7, #2, #0, ne
            (0x7A421820, 0x7A431820, 0x7A4218E0, 0x7A4318E0),
        )

        for original, patched, found, expected in cases:

            with self.subTest(original=hex(original)):

                written, _renaming = arm64.transplant_registers(
                    original, patched, found
                )

                self.assertEqual(written, expected)

    def refused(self, original, patched, found):

        with self.assertRaises(ValueError):
            arm64.transplant_registers(original, patched, found)

    def test_patch_changes_a_register(self):

        # cmp w21, #0x17 -> cmp w20, #0x17
        self.refused(0x71005EBF, 0x71005E9F, 0x71005EDF)

    def test_patch_changes_the_instruction(self):

        # qcsubsys: cbnz x19 -> ldrb w8, [x19, #0x608]
        self.refused(0xB5000053, 0x39582268, 0xB5000040)

    def test_other_width(self):

        # found cmp x22, #0x17
        self.refused(0x71005EBF, 0x710046BF, 0xF1005EDF)

    def test_other_constant_in_the_build(self):

        # found cmp w22, #0x18
        self.refused(0x71005EBF, 0x710046BF, 0x710062DF)

    def test_not_one_to_one(self):

        # add w21, w21, #1 ; found add w22, w23, #1
        self.refused(0x110006B5, 0x11000AB5, 0x110006F6)

        # add w21, w22, #1 ; found add w23, w23, #1
        self.refused(0x110006D5, 0x11000AD5, 0x110006F7)

    def test_stack_pointer_or_zero_register(self):

        # add x0, sp, #8 ; found add x0, x1, #8
        self.refused(0x910023E0, 0x910043E0, 0x91002020)

        # cmp w21 (rd = zr) ; found subs w3, w21
        self.refused(0x71005EBF, 0x710046BF, 0x71005EA3)

    def test_fixed_registers(self):

        # add x29, x29, #8 ; found add x19, x19, #8
        self.refused(0x910023BD, 0x910043BD, 0x91002273)

        # mov w30, #1 ; found mov w3, #1
        self.refused(0x5280003E, 0x5280005E, 0x52800023)

        # mov w3, #1 ; found mov w18, #1
        self.refused(0x52800023, 0x52800043, 0x52800032)

    def test_prefetch_is_not_a_register(self):

        # prfm pldl1keep, [x1, #8] ; "found" prfm pldl2keep, [x1, #8]
        self.refused(0xF9800420, 0xF9800820, 0xF9800422)

    def test_floating_point_load_is_left_alone(self):

        # ldr d0, [x1, #8] -> #16 ; found ldr d0, [x2, #8]
        self.refused(0xFD400420, 0xFD400820, 0xFD400440)

    def test_renaming_of_two_words(self):

        self.assertEqual(
            arm64.register_renaming(0x710046BF, 0x710046DF),
            {31: 31, 21: 22},
        )

        with self.assertRaises(ValueError):
            arm64.register_renaming(0x710046BF, 0x71004ADF)


def build(words, base=0x1000):
    """
    A target-like object over the given instruction words, and its
    instructions.
    """

    import semantic

    pg = semantic.pg

    data = b"".join(w.to_bytes(4, "little") for w in words)

    instructions = pg.disassemble_section(
        data,
        {
            "name": ".text",
            "virtual_address": base,
            "raw_offset": 0,
            "raw_size": len(data),
            "virtual_size": len(data),
        },
    )

    disassembly = {".text": instructions}

    code = pg.CodeIndex(disassembly, [])

    an = types.SimpleNamespace(code=code, disassembly=disassembly)

    target = types.SimpleNamespace(
        an=an,
        instruction_at=lambda rva: (
            instructions[code.by_rva[rva][1]]
            if rva in code.by_rva
            else None
        ),
    )

    return target, instructions


def patch_for(original_words, index, patched_word, **more):
    """
    (InstructionPatch, block) for instruction `index` of the code of
    the patch's base, as patchgen records it.
    """

    from patchmodel import InstructionPatch

    _target, instructions = build(original_words)

    ins = instructions[index]

    entry = {
        "rva": hex(ins["rva"]),
        "original_bytes": ins["bytes"],
        "patched_bytes": word(patched_word),
        "original_masked_bytes": ins["masked"],
        "instruction_bytes_before": [
            x["bytes"] for x in instructions[max(0, index - 10):index]
        ],
        "instruction_context_before": [
            x["canonical"] for x in instructions[max(0, index - 10):index]
        ],
        "instruction_bytes_after": [
            x["bytes"] for x in instructions[index + 1:index + 11]
        ],
        "instruction_context_after": [
            x["canonical"] for x in instructions[index + 1:index + 11]
        ],
        "moved_from": None,
        "patched_reference": None,
        "field": None,
        "patch_target_section": None,
    }

    entry.update(more)

    patch = InstructionPatch(
        rva=ins["rva"],
        original=bytes.fromhex(ins["bytes"]),
        patched=bytes.fromhex(entry["patched_bytes"]),
        entry=entry,
    )

    return patch, {"instructions": [entry]}


# The loop end of the patch's base: inner counter w22, outer w21
BASE = [
    add_w(22, 22, 1),
    cbnz_x(20, -0x20),
    add_w(21, 21, 1),
    cmp_w(21, 0x17),
    b_lo(-0x40),
    mov_w(3, 21),
]

PATCHED = cmp_w(21, 0x11)

# The same statements with the counters in each other's registers:
# two neighbours show the outer counter in w22
BUILD = [
    add_w(21, 21, 1),
    cbnz_x(20, -0x20),
    add_w(22, 22, 1),
    cmp_w(22, 0x17),
    b_lo(-0x40),
    mov_w(3, 22),
]

# As in the real build, with an instruction more after the compare:
# the code after it does not run in parallel with the base's, and
# only the increment shows the renaming
BUILD_ONE_NEIGHBOUR = [
    add_w(21, 21, 1),
    cbnz_x(20, -0x20),
    add_w(22, 22, 1),
    cmp_w(22, 0x17),
    add_x(23, 23, 1),
    b_lo(-0x44),
    mov_w(3, 22),
]


class RenameTests(unittest.TestCase):

    def setUp(self):

        import patch_apply

        self.pa = patch_apply

    def check(self, build_words, index=3, base=BASE, loose=False, **more):

        target, instructions = build(build_words)

        patch, block = patch_for(base, 3, PATCHED, **more)

        return self.pa.check_replaced_instruction(
            target,
            patch,
            instructions[index]["rva"],
            loose,
            block,
            quiet=True,
        )

    def refused(self, *arguments, **more):

        from exceptions import PatchValidationError

        with self.assertRaises(PatchValidationError) as raised:
            self.check(*arguments, **more)

        self.assertIn("other registers", str(raised.exception))

        return str(raised.exception)

    def test_same_registers_take_the_recorded_bytes(self):

        self.assertIsNone(self.check(BASE))

    def test_counters_swapped(self):

        written, renaming = self.check(BUILD)

        self.assertEqual(written.hex(), word(cmp_w(22, 0x11)))

        self.assertEqual(renaming, {"x21": "x22"})

    def test_one_neighbour_is_not_enough(self):

        text = self.refused(BUILD_ONE_NEIGHBOUR)

        self.assertIn("only one instruction", text)

    def test_same_word_on_another_variable(self):

        # The build has the base's compare, bit for bit, but the
        # increment before it is of w22: here the compare is on the
        # other counter
        from exceptions import PatchValidationError

        build_words = list(BUILD)

        build_words[3] = cmp_w(21, 0x17)

        with self.assertRaises(PatchValidationError) as raised:
            self.check(build_words)

        self.assertIn("another variable", str(raised.exception))

    def test_same_word_with_other_registers_around_it(self):

        # Other registers next to the place, none of them the
        # compare's: nothing contradicts
        build_words = list(BASE)

        build_words[0] = add_w(24, 24, 1)

        build_words[1] = cbnz_x(19, -0x20)

        self.assertIsNone(self.check(build_words))

    def test_neighbour_uses_the_register_differently(self):

        # The increment before the compare is of another variable
        build_words = list(BUILD)

        build_words[2] = add_w(21, 21, 1)

        text = self.refused(build_words)

        self.assertIn("differently", text)

    def test_counterpart_register_used_by_another_statement(self):

        # The base increments w21; the build something else, but uses
        # w22 where the base uses another register
        base = list(BASE)

        base[2] = add_w(23, 23, 1)

        build_words = list(BUILD)

        target, instructions = build(build_words)

        patch, block = patch_for(base, 3, PATCHED)

        from exceptions import PatchValidationError

        with self.assertRaises(PatchValidationError):

            self.pa.check_replaced_instruction(
                target, patch, instructions[3]["rva"], False, block,
                quiet=True,
            )

    def test_no_neighbour_shows_the_register(self):

        base = [NOP, MOV_X0_X1, NOP, cmp_w(21, 0x17), NOP]

        build_words = [NOP, MOV_X0_X1, NOP, cmp_w(22, 0x17), NOP]

        target, instructions = build(build_words)

        patch, block = patch_for(base, 3, PATCHED)

        from exceptions import PatchValidationError

        with self.assertRaises(PatchValidationError) as raised:

            self.pa.check_replaced_instruction(
                target, patch, instructions[3]["rva"], False, block,
                quiet=True,
            )

        self.assertIn("no instruction next to", str(raised.exception))

    def test_evidence_is_not_taken_across_changed_code(self):

        # The increment is there, but behind an instruction the base
        # does not have: the two do not run in parallel up to it
        build_words = [
            add_w(21, 21, 1),
            add_w(22, 22, 1),
            cbnz_x(20, -0x20),
            MOV_X0_X1,
            cmp_w(22, 0x17),
            b_lo(-0x44),
        ]

        base = [
            add_w(22, 22, 1),
            add_w(21, 21, 1),
            cbnz_x(20, -0x20),
            cmp_w(21, 0x17),
            b_lo(-0x40),
        ]

        target, instructions = build(build_words)

        patch, block = patch_for(base, 3, PATCHED)

        from exceptions import PatchValidationError

        with self.assertRaises(PatchValidationError):

            self.pa.check_replaced_instruction(
                target, patch, instructions[4]["rva"], False, block,
                quiet=True,
            )

    def test_loose_match(self):

        self.refused(BUILD, loose=True)

    def test_hook_or_reference(self):

        self.refused(BUILD, patched_reference={"kind": "branch"})

        self.refused(BUILD, patch_target_section=".patch")

    def test_moved_instruction(self):

        self.refused(BUILD, moved_from=1)

    def test_field(self):

        self.refused(BUILD, field={"displacement": "0x8", "size": 0})

    def test_block_of_two_instructions(self):

        target, instructions = build(BUILD)

        patch, block = patch_for(BASE, 3, PATCHED)

        block["instructions"].append(dict(block["instructions"][0]))

        from exceptions import PatchValidationError

        with self.assertRaises(PatchValidationError) as raised:

            self.pa.check_replaced_instruction(
                target, patch, instructions[3]["rva"], False, block,
                quiet=True,
            )

        self.assertIn("several instructions", str(raised.exception))

    def test_patch_that_changes_the_register_is_refused(self):

        target, instructions = build(BUILD)

        # cmp w21, #0x17 -> cmp w20, #0x17
        patch, block = patch_for(BASE, 3, cmp_w(20, 0x17))

        from exceptions import PatchValidationError

        with self.assertRaises(PatchValidationError):

            self.pa.check_replaced_instruction(
                target, patch, instructions[3]["rva"], False, block,
                quiet=True,
            )


REPOSITORY = os.path.dirname(PROJECT)

IPCC_PATCH = os.path.join(REPOSITORY, "otherpatches", "IPCC", "patch.json")

IPCC_BUILD = os.path.join(
    REPOSITORY, "otherpatches", "_new", "ipcc", "qcipcc8280.sys"
)


@unittest.skipUnless(
    os.path.exists(IPCC_PATCH) and os.path.exists(IPCC_BUILD),
    "qcipcc files not present",
)
class IpccTests(unittest.TestCase):

    def test_patch_is_written_with_the_builds_register(self):

        from tests.verify_output import read_sections, verify_output

        with tempfile.TemporaryDirectory() as work:

            output = os.path.join(work, "out.sys")
            report = os.path.join(work, "out.json")

            result = subprocess.run(
                [
                    sys.executable,
                    os.path.join(PROJECT, "patch_apply.py"),
                    IPCC_PATCH,
                    IPCC_BUILD,
                    output,
                    "--report",
                    report,
                ],
                capture_output=True,
                text=True,
                cwd=PROJECT,
            )

            self.assertEqual(result.returncode, 0, result.stdout)

            self.assertIn("Registers renamed : 1", result.stdout)

            self.assertIn("x21 of the patch is x22", result.stdout)

            with open(IPCC_BUILD, "rb") as f:
                before = f.read()

            with open(output, "rb") as f:
                after = f.read()

            text = read_sections(before)[".text"]

            start = text["raw_offset"]

            changed = {
                text["virtual_address"] + i: after[start + i:start + i + 4].hex()
                for i in range(0, text["raw_size"], 4)
                if before[start + i:start + i + 4]
                != after[start + i:start + i + 4]
            }

            self.assertEqual(
                changed,
                {0x1EF0: "21028052", 0x38E8: "df460071", 0x4490: "37028052"},
            )

            count, problems = verify_output(output, IPCC_PATCH, report=report)

            self.assertEqual(problems, [])

            # A report that does not state the renaming does not pass
            import json

            with open(report, encoding="utf-8") as f:
                document = json.load(f)

            for resolution in document["resolutions"]:
                resolution.pop("registers", None)

            count, problems = verify_output(
                output, IPCC_PATCH, report=document
            )

            self.assertEqual(len(problems), 1)


if __name__ == "__main__":
    unittest.main()
