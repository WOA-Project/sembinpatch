# Tests of the position of an instruction block among the strings its
# function refers to (string_order), which keeps a block out of a
# repeated stanza of the same function.
#
# The tests on a real driver need the generated 8150 patch (patch.json
# and original.sys next to patch_apply.py); skipped when absent.

import json
import os
import unittest

from tests import PROJECT


PATCH = os.path.join(PROJECT, "patch.json")
BASE = os.path.join(PROJECT, "original.sys")

HAVE_FILES = os.path.exists(PATCH) and os.path.exists(BASE)

# A block inside a function made of repeated trace statements
STANZA_BLOCK = 0x20bcb8

# The same statement one stanza further, after the next string
NEXT_STANZA = 0x20bedc


def _resolver(strings):
    """
    A SemanticResolver whose function holds the given
    [(instruction index, text)].
    """

    import semantic

    resolver = semantic.SemanticResolver.__new__(semantic.SemanticResolver)

    resolver._function_strings = lambda name, index: strings

    return resolver


class StringOrderTests(unittest.TestCase):

    BLOCK = {"string_order": {"before": ["one"], "after": ["two", "three"]}}

    def order(self, strings, index=10, count=1, block=None):

        return _resolver(strings)._string_order(
            block or self.BLOCK, ".text", index, count
        )

    def test_same_side(self):

        self.assertIs(self.order([(2, "one"), (20, "two")]), True)

    def test_code_added_in_between(self):

        # Other strings in between change nothing
        self.assertIs(
            self.order([(2, "one"), (5, "new"), (12, "new2"), (30, "three")]),
            True,
        )

    def test_string_after_is_now_before(self):

        self.assertIs(self.order([(2, "one"), (5, "two"), (30, "three")]), False)

    def test_string_before_is_now_after(self):

        self.assertIs(self.order([(12, "one"), (20, "two")]), False)

    def test_string_on_both_sides_says_nothing(self):

        self.assertIsNone(self.order([(2, "two"), (20, "two")]))

    def test_no_recorded_string_found(self):

        self.assertIsNone(self.order([(2, "else")]))

    def test_strings_inside_the_block_are_ignored(self):

        self.assertIsNone(self.order([(10, "two"), (11, "one")], count=2))

    def test_nothing_recorded(self):

        empty = {"string_order": {"before": [], "after": []}}

        self.assertIsNone(self.order([(2, "one")], block=empty))
        self.assertIsNone(self.order([(2, "one")], block={"kind": "x"}))


@unittest.skipUnless(HAVE_FILES, "generated 8150 patch not present")
class _Function(dict):
    pass


def _aligned_resolver(shapes):
    """
    A SemanticResolver whose target is one function made of the given
    instruction shapes (one letter each), at RVAs 0, 4, 8...
    """

    import types

    import semantic

    resolver = semantic.SemanticResolver.__new__(semantic.SemanticResolver)

    body = [
        {"rva": 4 * i, "canonical": "OP%s X0" % c}
        for i, c in enumerate(shapes)
    ]

    resolver.target = types.SimpleNamespace(
        map=None,
        an=types.SimpleNamespace(
            disassembly={".text": body},
            code=types.SimpleNamespace(
                by_rva={ins["rva"]: (".text", i) for i, ins in enumerate(body)}
            ),
        ),
    )

    resolver._shapes_cache = {}
    resolver._interval_cache = {}
    resolver._agreement_cache = {}

    function = {"section": ".text", "first_index": 0, "end_index": len(body)}

    return resolver, function


def _block(shapes, index):
    """
    A one-instruction block at the given index of a function made of
    the given shapes, as patchgen records it.
    """

    import semantic

    pg = semantic.pg

    def text(c):
        return "OP%s X0" % c

    return {
        "start_rva": hex(4 * index),
        "instructions": [{"canonical_original": text(shapes[index])}],
        "alignment": {
            "before": "".join(
                pg.shape_hash(text(c)) for c in shapes[:index][::-1]
            ),
            "after": "".join(
                pg.shape_hash(text(c)) for c in shapes[index + 1:]
            ),
        },
    }


class AlignmentTests(unittest.TestCase):
    """
    The neighbourhood rule: a place of a changed function is the
    block's only when the recorded neighbours agree there clearly
    further than at any other place holding the same instructions.
    """

    # Two look-alike stretches (x marks the block's instruction)
    BASE = "abcdefghxijklmnop" + "QRSTUVWXxYZ012345"

    def check(self, target, index, expected):

        resolver, function = _aligned_resolver(target)

        block = _block(self.BASE, self.BASE.index("x"))

        self.assertIs(
            resolver._out_of_place(block, function, 4 * index, ["OPx X0"]),
            expected,
        )

    def test_same_function(self):

        self.check(self.BASE, 8, False)
        self.check(self.BASE, 25, True)

    def test_neighbours_changed_on_both_sides(self):

        target = self.BASE.replace("hxi", "?x!")

        self.check(target, 8, False)
        self.check(target, 25, True)

    def test_instructions_added_before(self):

        target = self.BASE.replace("hx", "h+++x")

        self.check(target, 11, False)
        self.check(target, 28, True)

    def test_instructions_removed_after(self):

        target = self.BASE.replace("xijk", "xk")

        self.check(target, 8, False)

    def test_own_place_gone(self):

        # Only the look-alike is left: not the block's
        target = self.BASE.replace("hxi", "h-i")

        self.check(target, 25, True)

    def test_two_copies_nothing_tells_apart(self):

        base = "abcdefghxijklmnop"

        resolver, function = _aligned_resolver(base + base)

        block = _block(base, 8)

        self.assertTrue(
            resolver._out_of_place(block, function, 4 * 8, ["OPx X0"])
        )

    def test_aligned_place(self):

        target = self.BASE.replace("hxi", "?x!")

        resolver, function = _aligned_resolver(target)

        block = _block(self.BASE, 8)

        self.assertEqual(
            resolver._aligned_place(block, function, ["OPx X0"]), 32
        )

    def test_no_record(self):

        resolver, function = _aligned_resolver(self.BASE)

        block = _block(self.BASE, 8)

        del block["alignment"]

        self.assertFalse(
            resolver._out_of_place(block, function, 4 * 25, ["OPx X0"])
        )

    def test_shape_ignores_immediates(self):

        import semantic

        shape = semantic.pg.instruction_shape

        self.assertEqual(
            shape("STP X29, X30, [SP, #-0X40]!"),
            shape("STP X29, X30, [SP, #-0X50]!"),
        )

        self.assertEqual(shape("MOV WR0, #0X153"), shape("MOV WR0, #12"))

        self.assertNotEqual(shape("MOV WR0, #1"), shape("MOV WR1, #1"))


class RealBlockTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        import semantic

        with open(PATCH, "r", encoding="utf-8") as f:
            cls.patch = json.load(f)

        with open(BASE, "rb") as f:
            data = f.read()

        cls.target = semantic.TargetAnalysis(
            data,
            cls.patch["address_map"],
            cls.patch["graph_identity"],
        )

        cls.resolver = semantic.SemanticResolver(cls.target)

        cls.blocks = [
            patch
            for patch in cls.patch["patches"]
            if patch["kind"] == "arm64_instruction_block"
        ]

    def order_at(self, block, rva):

        name, index = self.target.an.code.by_rva[rva]

        return self.resolver._string_order(
            block, name, index, len(block["instructions"])
        )

    def test_every_block_records_its_position(self):

        for block in self.blocks:
            self.assertIn("string_order", block, block["start_rva"])

    def test_no_block_contradicts_itself_in_the_base(self):

        for block in self.blocks:

            self.assertIsNot(
                self.order_at(block, int(block["start_rva"], 16)),
                False,
                block["start_rva"],
            )

    def test_next_stanza_is_refused(self):

        block = next(
            b for b in self.blocks
            if int(b["start_rva"], 16) == STANZA_BLOCK
        )

        self.assertIs(self.order_at(block, STANZA_BLOCK), True)
        self.assertIs(self.order_at(block, NEXT_STANZA), False)

    def test_base_is_not_taken_for_already_patched(self):

        for block in self.blocks:

            first = block["instructions"][0]

            found = self.resolver._block_already_patched(
                block,
                [ins["canonical_patched"] for ins in block["instructions"]],
                first,
            )

            self.assertEqual(found, {}, block["start_rva"])

    def test_every_block_records_its_neighbourhood(self):

        import semantic

        digits = semantic.pg.SHAPE_DIGITS

        for block in self.blocks:

            alignment = block["alignment"]

            self.assertTrue(alignment["before"] or alignment["after"])

            self.assertEqual(len(alignment["before"]) % digits, 0)
            self.assertEqual(len(alignment["after"]) % digits, 0)

    def test_every_block_resolves_in_the_base(self):

        for block in self.blocks:

            resolution = self.resolver.resolve_block(block)

            self.assertEqual(resolution.status.value, "resolved")
            self.assertEqual(resolution.rva, int(block["start_rva"], 16))


if __name__ == "__main__":
    unittest.main()
