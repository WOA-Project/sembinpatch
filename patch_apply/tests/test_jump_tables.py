# Tests of patches to the jump table of a switch statement
# (patch_gen/jumptable.py, SemanticResolver.resolve_jump_table) and of
# patchgen's refusal of two files that are not the same build.
#
# Found with the qcpmic driver: a hand patch sends two more cases of
# two switch statements to the code of the accepted cases by changing
# bytes of their jump tables. Those bytes are distances to the code of
# the cases; a newer build of the driver has other values in every
# entry.

import json
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest

import tests  # noqa: F401  (sets the module path)
from tests import PROJECT

from patchmodel import Resolution, ResolutionStatus


NOP = 0xD503201F
RET = 0xD65F03C0

BASE = 0x1000


def adr(rd, pc, target):

    imm = (target - pc) & 0x1FFFFF

    return 0x10000000 | ((imm & 3) << 29) | ((imm >> 2) << 5) | rd


def load(size, signed, rt, rn, rm):
    """
    ldr[s]{b,h,w} rt, [xn, wm, uxtw #size]
    """

    return (
        (size << 30)
        | 0x38200800
        | ((2 if signed else 1) << 22)
        | (rm << 16)
        | (2 << 13)
        | ((1 if size else 0) << 12)
        | (rn << 5)
        | rt
    )


def add_lsl2(rd, rn, rm):
    return 0x8B000000 | (rm << 16) | (2 << 10) | (rn << 5) | rd


def add_extended(rd, rn, rm, option):
    return 0x8B200000 | (rm << 16) | (option << 13) | (2 << 10) | (rn << 5) | rd


def switch(
    handlers,
    cases,
    size=0,
    signed=True,
    bias=0x1E,
    table_first=False,
    own_base=False,
    extended=None,
    bound=None,
    padding=0,
    hardened=False,
    unoptimised=False,
):
    """
    A switch statement as the compiler emits it.

    handlers: instructions of each handler's code (the last is the
    default); cases: for each table entry the handler it leads to.

    Returns (words and table bytes as one blob, RVA of the dispatch).
    """

    head = (3 if bias is not None else 2) + (3 if hardened else 0)

    if unoptimised:
        head += 3

    length = 5 if own_base else 4

    dispatch = BASE + 4 * (padding + head)

    after = dispatch + 4 * length

    table_bytes = len(cases) << size

    table_words = (table_bytes + 3) // 4

    if table_first:
        table = after
        code = table + 4 * table_words
    else:
        code = after
        table = code + 4 * sum(handlers)

    starts = []

    position = code

    for count in handlers:
        starts.append(position)
        position += 4 * count

    base = starts[0] if own_base else table

    words = [NOP] * padding

    # The register the bound is checked on
    checked = 8 if unoptimised else 10

    if bias is not None:
        # sub w10, w5, #bias (unoptimised: sub w8, w8, #bias)
        words.append(
            0x51000000
            | (bias << 10)
            | ((8 if unoptimised else 5) << 5)
            | checked
        )

    if unoptimised:

        # str w8, [sp, #0x28] ; ldr w8, [sp, #0x28]
        words.append(0xB90003E0 | (10 << 10) | 8)
        words.append(0xB94003E0 | (10 << 10) | 8)

    # cmp w10, #n ; b.hi default
    words.append(
        0x7100001F
        | ((len(cases) - 1 if bound is None else bound) << 10)
        | (checked << 5)
    )

    branch_at = dispatch - (16 if hardened else 8 if unoptimised else 4)

    words.append(
        0x54000008 | ((((starts[-1] - branch_at) >> 2) & 0x7FFFF) << 5)
    )

    if unoptimised:

        # ldr w10, [sp, #0x28]
        words.append(0xB94003E0 | (10 << 10) | 10)

    if hardened:

        # cmp w10, #n ; csel w10, w10, wzr, ls ; csdb
        words.append(words[-2])
        words.append(0x1A9F9000 | (10 << 5) | 10)
        words.append(0xD503229F)

    words.append(adr(9, dispatch, table))

    words.append(load(size, signed, 8, 9, 10))

    # The base in a register of its own, or in the table's again
    base_register = 9 if own_base == "reused" or not own_base else 11

    if own_base:
        words.append(adr(base_register, dispatch + 8, base))

    words.append(
        add_lsl2(8, base_register, 8)
        if extended is None
        else add_extended(8, base_register, 8, extended)
    )

    # br x8
    words.append(0xD61F0000 | (8 << 5))

    entries = b"".join(
        (((starts[handler] - base) // 4) & ((1 << (8 << size)) - 1)).to_bytes(
            1 << size, "little"
        )
        for handler in cases
    ).ljust(4 * table_words, b"\0")

    body = b"".join(
        b"".join(w.to_bytes(4, "little") for w in [NOP] * (count - 1) + [RET])
        for count in handlers
    )

    blob = b"".join(w.to_bytes(4, "little") for w in words)

    blob += entries + body if table_first else body + entries

    return blob, dispatch


def analysis(blob):
    """
    What jumptable.py needs of an Analysis, over one code section.
    """

    import semantic

    pg = semantic.pg

    section = {
        "name": ".text",
        "virtual_address": BASE,
        "raw_offset": 0,
        "raw_size": len(blob),
        "virtual_size": len(blob),
    }

    disassembly = {".text": pg.disassemble_section(blob, section)}

    def inside(rva):
        return BASE <= rva < BASE + len(blob)

    return types.SimpleNamespace(
        code=pg.CodeIndex(disassembly, []),
        disassembly=disassembly,
        image=types.SimpleNamespace(
            data=blob,
            offset_of=lambda rva: rva - BASE if inside(rva) else None,
            section_of=lambda rva: section if inside(rva) else None,
        ),
    )


def jt():

    import semantic

    return semantic.pg.jumptable


# Handlers of 3, 5 and 2 instructions and the default; which of them
# each of the eight cases goes to
HANDLERS = [3, 5, 2, 1]
CASES = [0, 0, 1, 3, 3, 2, 3, 0]


class RecogniserTests(unittest.TestCase):

    def found(self, **options):

        blob, dispatch = switch(HANDLERS, CASES, **options)

        an = analysis(blob)

        tables = jt().find_jump_tables(an)

        self.assertEqual(len(tables), 1)

        table = tables[0]

        self.assertEqual(table, jt().dispatch_at(an, dispatch))

        self.assertEqual(table["dispatch_rva"], dispatch)

        self.assertEqual(table["count"], len(CASES))

        # Entries that go to the same handler lead to the same place
        self.assertEqual(
            jt().partition(table["targets"]),
            [CASES.index(c) for c in CASES],
        )

        self.assertEqual(
            [t == table["default_rva"] for t in table["targets"]],
            [c == 3 for c in CASES],
        )

        return table

    def test_signed_bytes(self):

        table = self.found()

        self.assertEqual(
            (table["entry_size"], table["signed"], table["bias"]),
            (1, True, 0x1E),
        )

        self.assertTrue(all(t < table["table_rva"] for t in table["targets"]))

    def test_unsigned_bytes(self):

        table = self.found(signed=False, table_first=True)

        self.assertEqual((table["entry_size"], table["signed"]), (1, False))

    def test_halfwords(self):

        self.assertEqual(self.found(size=1)["entry_size"], 2)

        self.assertFalse(
            self.found(size=1, signed=False, table_first=True)["signed"]
        )

    def test_words(self):

        self.assertEqual(self.found(size=2)["entry_size"], 4)

    def test_without_bias(self):

        self.assertIsNone(self.found(bias=None)["bias"])

    def test_base_of_its_own(self):

        table = self.found(own_base=True, signed=False)

        self.assertNotEqual(table["base_rva"], table["table_rva"])

        self.assertEqual(table["length"], 5)

    def test_base_in_the_register_of_the_table(self):

        # adr x9, table ; ldrsw x8, [x9, w10, uxtw #2] ; adr x9, base
        table = self.found(own_base="reused", size=2)

        self.assertNotEqual(table["base_rva"], table["table_rva"])

        self.assertEqual((table["entry_size"], table["length"]), (4, 5))

    def test_index_clamped_against_speculation(self):

        table = self.found(hardened=True, own_base="reused", size=2)

        self.assertEqual(table["bias"], 0x1E)

        self.assertEqual(table["bound_rva"], table["dispatch_rva"] - 20)

    def test_clamp_with_another_bound_is_not_recognised(self):

        blob, dispatch = switch(HANDLERS, CASES, hardened=True)

        offset = dispatch - BASE - 12

        # The second compare is with another number
        other = (0x7100001F | (3 << 10) | (10 << 5)).to_bytes(4, "little")

        blob = blob[:offset] + other + blob[offset + 4:]

        self.assertEqual(jt().find_jump_tables(analysis(blob)), [])

    def test_index_in_a_stack_slot(self):

        table = self.found(unoptimised=True, own_base="reused", size=2)

        self.assertEqual(table["bias"], 0x1E)

        self.assertIsNone(self.found(unoptimised=True, bias=None)["bias"])

    def test_index_from_another_stack_slot_is_not_recognised(self):

        blob, dispatch = switch(HANDLERS, CASES, unoptimised=True)

        offset = dispatch - BASE - 4

        # ldr w10, [sp, #0x30]
        other = (0xB94003E0 | (12 << 10) | 10).to_bytes(4, "little")

        blob = blob[:offset] + other + blob[offset + 4:]

        self.assertEqual(jt().find_jump_tables(analysis(blob)), [])

    def test_extended_add(self):

        # ldrb w8 ; add x8, x9, w8, sxtb #2
        table = self.found(signed=False, extended=4)

        self.assertTrue(table["signed"])

    def test_extension_of_another_width_is_not_recognised(self):

        blob, _dispatch = switch(HANDLERS, CASES, extended=5)

        self.assertEqual(jt().find_jump_tables(analysis(blob)), [])

    def test_without_a_bound_it_is_not_recognised(self):

        blob, dispatch = switch(HANDLERS, CASES)

        # The compare becomes a NOP
        offset = dispatch - BASE - 8

        blob = blob[:offset] + NOP.to_bytes(4, "little") + blob[offset + 4:]

        self.assertEqual(jt().find_jump_tables(analysis(blob)), [])

    def test_entry_out_of_the_section_is_not_recognised(self):

        blob, dispatch = switch(HANDLERS, CASES)

        an = analysis(blob)

        table = jt().dispatch_at(an, dispatch)

        offset = table["table_rva"] - BASE

        # A distance of 127 instructions leaves the section
        blob = blob[:offset] + b"\x7f" + blob[offset + 1:]

        self.assertEqual(jt().find_jump_tables(analysis(blob)), [])

    def test_encode(self):

        table = self.found()

        for value, target in zip(table["values"], table["targets"]):
            self.assertEqual(jt().encode(table, target), value)

        self.assertIsNone(jt().encode(table, table["base_rva"] + 4 * 200))

        self.assertIsNone(jt().encode(table, table["base_rva"] + 2))


def patch_of(an, dispatch, changes):
    """
    The jump table patch patchgen writes for a switch of the patch's
    base: changes is {entry: entry whose code it joins, "default", or
    an address}.
    """

    module = jt()

    table = module.dispatch_at(an, dispatch)

    patched = list(table["targets"])

    for index, to in changes.items():

        patched[index] = (
            table["default_rva"]
            if to == "default"
            else table["targets"][to]
            if to < BASE
            else to
        )

    classes, to_default = module.partition(
        table["targets"], table["default_rva"]
    )

    patched_classes, patched_to_default = module.partition(
        patched, table["default_rva"]
    )

    size = table["entry_size"]

    return {
        "kind": "arm64_jump_table",
        "section": ".text",
        "rva": hex(table["table_rva"]),
        "file_offset": table["table_rva"] - BASE,
        "entry_size": size,
        "signed": table["signed"],
        "count": table["count"],
        "bias": table["bias"],
        "base_offset": table["base_rva"] - table["table_rva"],
        "partition": classes,
        "default_entries": [i for i, f in enumerate(to_default) if f],
        "patched_partition": patched_classes,
        "patched_default_entries": [
            i for i, f in enumerate(patched_to_default) if f
        ],
        "entries": [
            {
                "index": index,
                "case": None,
                "rva": hex(table["table_rva"] + index * size),
                "file_offset": table["table_rva"] - BASE + index * size,
                "original": table["values"][index].to_bytes(
                    size, "little"
                ).hex(),
                "patched": (module.encode(table, patched[index]) or 0).to_bytes(
                    size, "little"
                ).hex(),
                "original_target": hex(table["targets"][index]),
                "patched_target": hex(patched[index]),
                "same_as": [
                    j
                    for j, target in enumerate(table["targets"])
                    if target == patched[index]
                ],
                "to_default": patched[index] == table["default_rva"],
            }
            for index in sorted(changes)
        ],
        "dispatch": {
            "start_rva": hex(dispatch),
            "instructions": [
                {
                    "rva": hex(dispatch + 4 * i),
                    "original_bytes": module._accessors(an)[0](
                        dispatch + 4 * i
                    ).to_bytes(4, "little").hex(),
                    "patched_bytes": module._accessors(an)[0](
                        dispatch + 4 * i
                    ).to_bytes(4, "little").hex(),
                }
                for i in range(table["length"])
            ],
        },
        "semantic_patch_id": "jt-test",
    }


def resolver(an, found_at, status=ResolutionStatus.RESOLVED):
    """
    A SemanticResolver over the build `an` whose search for the
    dispatch code ends at found_at.
    """

    import semantic

    r = semantic.SemanticResolver.__new__(semantic.SemanticResolver)

    r.target = types.SimpleNamespace(an=an)

    r.resolve_block = lambda block: Resolution(
        kind="instruction_block",
        patch_id="dispatch",
        status=status,
        rva=found_at if status is ResolutionStatus.RESOLVED else None,
        confidence=0.9,
        methods=["context_10"],
        message="" if status is ResolutionStatus.RESOLVED else "nowhere",
    )

    return r


class TransplantTests(unittest.TestCase):

    def setUp(self):

        blob, self.dispatch = switch(HANDLERS, CASES)

        self.base = analysis(blob)

    def build(self, handlers=(7, 4, 9, 2), cases=CASES, **options):
        """
        Another build of the switch: handlers of other lengths, so
        every entry has another value, and the switch elsewhere.
        """

        blob, dispatch = switch(list(handlers), cases, padding=5, **options)

        return analysis(blob), dispatch

    def resolve(self, changes, an=None, dispatch=None, **options):

        if an is None:
            an, dispatch = self.build(**options)

        patch = patch_of(self.base, self.dispatch, changes)

        return resolver(an, dispatch).resolve_jump_table(patch), an, dispatch

    def test_case_joins_other_cases(self):

        # Cases 3 and 6 (default) now go where case 2 goes
        resolution, an, dispatch = self.resolve({3: 2, 6: 2})

        self.assertIs(resolution.status, ResolutionStatus.RESOLVED)

        table = jt().dispatch_at(an, dispatch)

        self.assertEqual(resolution.rva, table["table_rva"])

        self.assertIn("switch_dispatch", resolution.methods)

        written = resolution.details["entries"]

        self.assertEqual([e["index"] for e in written], [3, 6])

        for entry in written:

            # The value this build's table has for case 2, which is
            # not the value of the patch's base
            self.assertEqual(int(entry["patched"], 16), table["values"][2])

            self.assertEqual(int(entry["original"], 16), table["values"][3])

            self.assertEqual(int(entry["target"], 16), table["targets"][2])

        base_table = jt().dispatch_at(self.base, self.dispatch)

        self.assertNotEqual(table["values"][2], base_table["values"][2])

    def test_case_goes_to_the_default(self):

        resolution, an, dispatch = self.resolve({0: "default"})

        self.assertIs(resolution.status, ResolutionStatus.RESOLVED)

        table = jt().dispatch_at(an, dispatch)

        self.assertEqual(
            int(resolution.details["entries"][0]["target"], 16),
            table["default_rva"],
        )

    def test_default_that_no_entry_leads_to(self):

        # No case goes to the default in either build; one is sent
        # there
        cases = [0, 0, 1, 2, 2, 2, 1, 0]

        blob, dispatch = switch(HANDLERS, cases)

        self.base, self.dispatch = analysis(blob), dispatch

        resolution, an, dispatch = self.resolve({1: "default"}, cases=cases)

        self.assertIs(resolution.status, ResolutionStatus.RESOLVED)

        table = jt().dispatch_at(an, dispatch)

        self.assertEqual(
            int(resolution.details["entries"][0]["patched"], 16),
            jt().encode(table, table["default_rva"]),
        )

    def refused(self, changes, text, **options):

        resolution, _an, _dispatch = self.resolve(changes, **options)

        self.assertIs(resolution.status, ResolutionStatus.NOT_FOUND)

        self.assertFalse(resolution.resolved)

        self.assertFalse(resolution.absent)

        self.assertIn(text, resolution.message)

        self.assertIsNone(resolution.rva)

    def test_other_number_of_cases(self):

        self.refused({3: 2}, "another number of entries", cases=CASES + [0])

    def test_other_lowest_case(self):

        self.refused({3: 2}, "another lowest case", bias=0x1F)

    def test_other_entry_size(self):

        self.refused({3: 2}, "entries of another size", size=1)

    def test_other_signedness(self):

        self.refused(
            {3: 2},
            "another signedness",
            signed=False,
            table_first=True,
        )

    def test_cases_grouped_differently(self):

        # Case 4 has code of its own in this build
        cases = list(CASES)

        cases[4] = 2

        self.refused({3: 2}, "other places", cases=cases)

    def test_code_no_case_leads_to(self):

        base_table = jt().dispatch_at(self.base, self.dispatch)

        # The second instruction of the first handler
        self.refused(
            {3: base_table["targets"][0] + 4},
            "no other case and not the default",
        )

    def test_value_out_of_range(self):

        # In this build the default is 140 instructions before the
        # table, which a signed byte does not reach
        resolution, _an, _dispatch = self.resolve(
            {0: "default"}, handlers=(7, 4, 9, 140)
        )

        self.assertIs(resolution.status, ResolutionStatus.NOT_FOUND)

        # (that table is not even recognised: its own entries would
        # not reach)
        self.assertIn("not a jump table dispatch", resolution.message)

    def test_destination_out_of_reach(self):

        # Unsigned bytes counted from the table, no case at the
        # default. In this build the default is more than 255
        # instructions behind the table.
        cases = [0, 0, 1, 2, 2, 2, 1, 0]

        blob, dispatch = switch(
            HANDLERS, cases, signed=False, table_first=True
        )

        self.base, self.dispatch = analysis(blob), dispatch

        resolution, _an, _dispatch = self.resolve(
            {1: "default"},
            handlers=(7, 4, 250, 2),
            cases=cases,
            signed=False,
            table_first=True,
        )

        self.assertIs(resolution.status, ResolutionStatus.NOT_FOUND)

        self.assertIn("can lead to", resolution.message)

        self.assertIsNone(resolution.rva)

    def test_dispatch_not_found(self):

        an, dispatch = self.build()

        patch = patch_of(self.base, self.dispatch, {3: 2})

        resolution = resolver(
            an, dispatch, ResolutionStatus.NOT_FOUND
        ).resolve_jump_table(patch)

        self.assertIs(resolution.status, ResolutionStatus.NOT_FOUND)

        self.assertIn("was not found by its dispatch code", resolution.message)

    def test_dispatch_ambiguous(self):

        an, dispatch = self.build()

        patch = patch_of(self.base, self.dispatch, {3: 2})

        resolution = resolver(
            an, dispatch, ResolutionStatus.AMBIGUOUS
        ).resolve_jump_table(patch)

        self.assertIs(resolution.status, ResolutionStatus.AMBIGUOUS)

    def test_place_found_is_not_a_dispatch(self):

        an, dispatch = self.build()

        patch = patch_of(self.base, self.dispatch, {3: 2})

        resolution = resolver(an, dispatch + 4).resolve_jump_table(patch)

        self.assertIs(resolution.status, ResolutionStatus.NOT_FOUND)

        self.assertIn("not a jump table dispatch", resolution.message)

    def test_already_patched(self):

        cases = list(CASES)

        cases[3] = 1

        resolution, _an, _dispatch = self.resolve({3: 2}, cases=cases)

        self.assertIs(resolution.status, ResolutionStatus.ALREADY_PATCHED)

    def test_two_patches_at_one_table(self):

        an, dispatch = self.build()

        patches = [
            patch_of(self.base, self.dispatch, {3: 2}),
            patch_of(self.base, self.dispatch, {3: 2}),
        ]

        resolutions = resolver(an, dispatch).resolve_jump_tables(patches)

        self.assertEqual(
            [r.status for r in resolutions],
            [ResolutionStatus.AMBIGUOUS] * 2,
        )


class LoaderTests(unittest.TestCase):

    def load(self, patch):

        from patchloader import PatchLoader

        with tempfile.TemporaryDirectory() as work:

            path = os.path.join(work, "patch.json")

            with open(path, "w", encoding="utf-8") as f:
                json.dump({"format_version": 3, "patches": [patch]}, f)

            return PatchLoader().load(path)

    def patch(self):

        blob, dispatch = switch(HANDLERS, CASES)

        return blob, patch_of(analysis(blob), dispatch, {3: 2})

    def test_loaded(self):

        _blob, patch = self.patch()

        db = self.load(patch)

        self.assertEqual(len(db.jump_tables), 1)

        self.assertEqual(db.jump_table_entry_count(), 1)

        self.assertEqual(db.total_operations(), 1)

    def test_entry_of_another_size_is_refused(self):

        from exceptions import PatchLoadError

        _blob, patch = self.patch()

        patch["entries"][0]["patched"] = "0000"

        with self.assertRaises(PatchLoadError):
            self.load(patch)

    def test_exact_operations(self):

        import patch_apply

        blob, patch = self.patch()

        db = self.load(patch)

        operations = patch_apply.build_exact_operations(db, None)

        self.assertEqual(len(operations), 1)

        image = bytearray(blob)

        self.assertEqual(patch_apply.apply_operations(image, operations), 1)

        entry = patch["entries"][0]

        self.assertEqual(
            image[entry["file_offset"]:entry["file_offset"] + 1].hex(),
            entry["patched"],
        )

        self.assertEqual(
            sum(1 for a, b in zip(image, blob) if a != b), 1
        )


class DifferentBuildTests(unittest.TestCase):

    def sections(self, size, **changes):

        section = {
            "name": ".text",
            "virtual_address": 0x1000,
            "virtual_size": size,
            "raw_offset": 0,
            "raw_size": size,
            "characteristics": 0x60000020,
        }

        section.update(changes)

        return {".text": section}

    def ask(self, original, modified, **changes):

        import semantic

        return semantic.pg.different_builds(
            original,
            modified,
            self.sections(len(original)),
            self.sections(len(modified), **changes),
        )

    def code(self, count, first=0):

        return b"".join(
            (0x52800000 | (((first + i) & 0xFFFF) << 5)).to_bytes(4, "little")
            for i in range(count)
        )

    def test_same_build_with_a_few_changes(self):

        original = self.code(20000)

        modified = bytearray(original)

        for i in range(0, 4 * 1500, 4):
            modified[i] ^= 1

        self.assertEqual(self.ask(original, bytes(modified)), [])

    def test_shifted_code(self):

        original = self.code(20000)

        # One instruction more at the start
        modified = (b"\x1f\x20\x03\xd5" + original)[:len(original)]

        reasons = self.ask(original, modified)

        self.assertEqual(len(reasons), 1)

        self.assertIn("instruction words", reasons[0])

    def test_small_file_that_differs_a_lot(self):

        # Fewer words than the limit: left to the ordinary diff
        self.assertEqual(self.ask(self.code(500), self.code(500, 7)), [])

    def test_moved_section(self):

        original = self.code(100)

        reasons = self.ask(original, original, raw_offset=0x400)

        self.assertEqual(len(reasons), 1)

        self.assertIn("raw_offset changed", reasons[0])


REPOSITORY = os.path.dirname(PROJECT)

EXTRA = os.path.join(REPOSITORY, "otherpatches", "_extra")

PMIC_OLD = os.path.join(EXTRA, "qcpmic8280.oldunmodified.sys")
PMIC_OLD_PATCHED = os.path.join(EXTRA, "qcpmic8350.oldpatched.sys")
PMIC_NEW = os.path.join(EXTRA, "qcpmic8280.newunmodified.sys")
PMIC_NEW_BY_HAND = os.path.join(EXTRA, "qcpmic8350.patchedbyhand.sys")

PATCHGEN = os.path.join(REPOSITORY, "patch_gen", "patchgen.py")


def read(path):

    with open(path, "rb") as f:
        return f.read()


@unittest.skipUnless(
    all(
        os.path.exists(path)
        for path in (PMIC_OLD, PMIC_OLD_PATCHED, PMIC_NEW, PMIC_NEW_BY_HAND)
    ),
    "qcpmic files not present",
)
class PmicTests(unittest.TestCase):
    """
    The patch is made from the old build and its hand-patched copy and
    applied to the new build. The same patch ported to the new build by
    hand is only what the result is compared with.
    """

    @classmethod
    def setUpClass(cls):

        cls.work = tempfile.TemporaryDirectory()

        cls.patch = os.path.join(cls.work.name, "qcpmic.patch.json")

        cls.generated = subprocess.run(
            [sys.executable, PATCHGEN, PMIC_OLD, PMIC_OLD_PATCHED, cls.patch],
            capture_output=True,
            text=True,
        )

    @classmethod
    def tearDownClass(cls):

        cls.work.cleanup()

    def apply(self, source, name, *options, patch=None):

        output = os.path.join(self.work.name, name)

        result = subprocess.run(
            [
                sys.executable,
                os.path.join(PROJECT, "patch_apply.py"),
                patch or self.patch,
                source,
                output,
                *options,
            ],
            capture_output=True,
            text=True,
            cwd=PROJECT,
        )

        return result, output

    def test_patch_has_the_table_entries(self):

        self.assertEqual(self.generated.returncode, 0, self.generated.stdout)

        with open(self.patch, encoding="utf-8") as f:
            root = json.load(f)

        tables = [
            p for p in root["patches"] if p["kind"] == "arm64_jump_table"
        ]

        self.assertEqual(len(tables), 2)

        for table in tables:

            self.assertEqual(
                (table["entry_size"], table["signed"], table["count"]),
                (1, True, 34),
            )

            self.assertEqual(table["bias"], 0x1E)

            # Models 0x32 and 0x34 join the accepted ones
            self.assertEqual(
                [(e["index"], e["case"]) for e in table["entries"]],
                [(20, 0x32), (22, 0x34)],
            )

            for entry in table["entries"]:
                self.assertIn(0, entry["same_as"])
                self.assertFalse(entry["to_default"])

        # No byte of a table is described as an instruction
        blocks = [
            p for p in root["patches"]
            if p["kind"] == "arm64_instruction_block"
        ]

        self.assertEqual(len(blocks), 5)

        self.assertEqual(root["validation"]["missing_changed_bytes"], 0)

    def test_exact_mode_rebuilds_the_patched_driver(self):

        result, output = self.apply(PMIC_OLD, "exact.sys")

        self.assertEqual(result.returncode, 0, result.stdout)

        self.assertEqual(read(output), read(PMIC_OLD_PATCHED))

    def test_new_build_gets_the_edits_of_the_port_by_hand(self):

        from tests.verify_output import read_sections, verify_output

        report = os.path.join(self.work.name, "new.json")

        result, output = self.apply(PMIC_NEW, "new.sys", "--report", report)

        self.assertEqual(result.returncode, 0, result.stdout)

        ours = read(output)

        by_hand = read(PMIC_NEW_BY_HAND)

        sections = read_sections(ours)

        self.assertEqual(
            {n: (s["raw_offset"], s["raw_size"]) for n, s in sections.items()},
            {
                n: (s["raw_offset"], s["raw_size"])
                for n, s in read_sections(by_hand).items()
            },
        )

        for name, s in sections.items():

            start, end = s["raw_offset"], s["raw_offset"] + s["raw_size"]

            self.assertEqual(ours[start:end], by_hand[start:end], name)

        count, problems = verify_output(output, self.patch, report=report)

        self.assertEqual(problems, [])

        with open(report, encoding="utf-8") as f:
            resolutions = json.load(f)["resolutions"]

        tables = [r for r in resolutions if r["kind"] == "jump_table"]

        self.assertEqual(
            [(r["status"], r["rva"]) for r in tables],
            [("resolved", "0x24a04"), ("resolved", "0x29184")],
        )

        # A wrong byte in a table entry is found by the checker
        damaged = bytearray(ours)

        text = sections[".text"]

        damaged[
            text["raw_offset"] + 0x24A04 + 20 - text["virtual_address"]
        ] ^= 1

        damaged_path = os.path.join(self.work.name, "damaged.sys")

        with open(damaged_path, "wb") as f:
            f.write(damaged)

        count, problems = verify_output(
            damaged_path, self.patch, report=report
        )

        self.assertEqual(len(problems), 1)

    def test_semantic_mode_on_the_base_equals_exact_mode(self):

        result, output = self.apply(PMIC_OLD, "fs.sys", "--force-semantic")

        self.assertEqual(result.returncode, 0, result.stdout)

        ours = read(output)

        reference = read(PMIC_OLD_PATCHED)

        from tests.verify_output import read_sections

        for name, s in read_sections(ours).items():

            start, end = s["raw_offset"], s["raw_offset"] + s["raw_size"]

            self.assertEqual(ours[start:end], reference[start:end], name)

    def test_skip_absent_does_not_leave_table_entries_out(self):

        result, output = self.apply(PMIC_NEW, "skip.sys", "--skip-absent")

        self.assertEqual(result.returncode, 0, result.stdout)

        self.assertNotIn("Left out", result.stdout)

        self.assertIn("In-place patches applied: 13", result.stdout)

    def test_other_build_as_the_modified_file_is_refused_at_once(self):

        started = time.time()

        result = subprocess.run(
            [
                sys.executable,
                PATCHGEN,
                PMIC_OLD,
                PMIC_NEW_BY_HAND,
                os.path.join(self.work.name, "wrong.json"),
            ],
            capture_output=True,
            text=True,
        )

        self.assertEqual(result.returncode, 2)

        self.assertIn("another build", result.stdout)

        self.assertFalse(
            os.path.exists(os.path.join(self.work.name, "wrong.json"))
        )

        self.assertLess(time.time() - started, 30)


XHCI_PATCH = os.path.join(REPOSITORY, "otherpatches", "USBHost", "patch.json")

XHCI_BUILD = os.path.join(
    REPOSITORY, "otherpatches", "_new", "QcXhciFilter", "QcXhciFilter8280.sys"
)


@unittest.skipUnless(
    os.path.exists(XHCI_PATCH) and os.path.exists(XHCI_BUILD),
    "QcXhciFilter files not present",
)
class AbsentCodeTests(unittest.TestCase):
    """
    The 8280 build of QcXhciFilter no longer has the register sequence
    four of the 104 patches edit.
    """

    def apply(self, work, *options):

        output = os.path.join(work, "out.sys")

        result = subprocess.run(
            [
                sys.executable,
                os.path.join(PROJECT, "patch_apply.py"),
                XHCI_PATCH,
                XHCI_BUILD,
                output,
                *options,
            ],
            capture_output=True,
            text=True,
            cwd=PROJECT,
        )

        return result, output

    def test_refused_with_the_reason_and_the_option(self):

        with tempfile.TemporaryDirectory() as work:

            report = os.path.join(work, "report.json")

            result, output = self.apply(work, "--report", report)

            self.assertEqual(result.returncode, 2)

            self.assertFalse(os.path.exists(output))

            self.assertIn(
                "4 of 104 patches edit instructions that this build "
                "does not have",
                result.stdout,
            )

            self.assertIn("--skip-absent", result.stdout)

            # What the patch does not cover is said on a refusal too
            self.assertIn("0xbfa0  mov w1, #0xb000", result.stdout)
            self.assertIn("0xbfe0  mov w1, #0x3000", result.stdout)

            with open(report, encoding="utf-8") as f:
                resolutions = json.load(f)["resolutions"]

            self.assertEqual(
                sorted(
                    r["recorded_rva"]
                    for r in resolutions
                    if r["status"] != "resolved"
                ),
                ["0x1b084", "0x1b0b0", "0x1b514", "0x1b540"],
            )

    def test_skip_absent_writes_the_other_hundred(self):

        with tempfile.TemporaryDirectory() as work:

            result, output = self.apply(work, "--skip-absent")

            self.assertEqual(result.returncode, 0, result.stdout)

            self.assertIn("Absent, left out  : 4", result.stdout)

            self.assertIn("In-place patches applied: 100", result.stdout)


if __name__ == "__main__":
    unittest.main()
