# Tests of the structure field offset of a patched instruction
# (patchgen.field_access, SemanticResolver.field_displacement) and of
# the count of agreeing neighbours (semantic._extension).
#
# Found with the qcsubsys driver: a structure had other fields before
# the one the patch uses in most builds, so the offset written in the
# patch (0x608) was 0x5e8 or 0x5f8 there.

import types
import unittest

import tests  # noqa: F401  (sets the module path)


def word(value):
    return value.to_bytes(4, "little").hex()


# ldrb w8, [x19, #0x608] / [x19, #0x5e8]; str x9, [x26, #0xf0]
LDRB_608 = word(0x39400000 | (0x608 << 10) | (19 << 5) | 8)
LDRB_5E8 = word(0x39400000 | (0x5E8 << 10) | (19 << 5) | 8)
STR_F0 = word(0xF9000000 | ((0xF0 >> 3) << 10) | (26 << 5) | 9)
STR_E8 = word(0xF9000000 | ((0xE8 >> 3) << 10) | (26 << 5) | 9)
# ldr x8, [sp, #0x10]
LDR_SP = word(0xF9400000 | ((0x10 >> 3) << 10) | (31 << 5) | 8)


class FieldAccessTests(unittest.TestCase):

    def setUp(self):

        import semantic

        self.access = semantic.pg.field_access

    def test_byte_field(self):

        self.assertEqual(self.access(LDRB_608), (0, 0x608))

    def test_scaled_field(self):

        self.assertEqual(self.access(STR_F0), (3, 0xF0))

    def test_stack_slot_is_not_a_field(self):

        self.assertIsNone(self.access(LDR_SP))

    def test_other_instruction(self):

        # mov w21, #2
        self.assertIsNone(self.access("55008052"))


def _resolver(instructions):
    """
    A SemanticResolver over a build that holds the given
    {rva: instruction bytes}; original RVAs translate to themselves.
    """

    import semantic

    resolver = semantic.SemanticResolver.__new__(semantic.SemanticResolver)

    resolver.target = types.SimpleNamespace(
        instruction_at=lambda rva: (
            {"bytes": instructions[rva]} if rva in instructions else None
        ),
        translate=lambda rva, interpolate=False: (
            (rva, "identical", 1.0) if rva in instructions else None
        ),
        map=None,
    )

    resolver._field_stand_ins = []

    return resolver


def _field(displacement, size, witnesses, **more):

    field = {
        "displacement": hex(displacement),
        "size": size,
        "same_as_original": False,
        "in_block": [],
        "witnesses": [
            {
                "rva": hex(rva),
                "canonical": "",
                "function_start_rva": "0x0",
                "alignment": {"before": "", "after": ""},
            }
            for rva in witnesses
        ],
    }

    field.update(more)

    return field


class FieldDisplacementTests(unittest.TestCase):

    def ask(self, instructions, field, block_rva=0x100):

        return _resolver(instructions).field_displacement(
            {}, block_rva, 0, field
        )

    def test_structure_did_not_change(self):

        found, votes = self.ask(
            {0x10: LDRB_608, 0x20: LDRB_608},
            _field(0x608, 0, [0x10, 0x20]),
        )

        self.assertEqual(found, 0x608)

    def test_field_moved(self):

        found, votes = self.ask(
            {0x10: LDRB_5E8, 0x20: LDRB_5E8},
            _field(0x608, 0, [0x10, 0x20]),
        )

        self.assertEqual(found, 0x5E8)

        self.assertEqual(votes, {0x5E8: 2})

    def test_another_structure_at_the_same_offset(self):

        # The recorded offset is given as often as the other one
        found, _votes = self.ask(
            {0x10: LDRB_608, 0x20: LDRB_5E8},
            _field(0x608, 0, [0x10, 0x20]),
        )

        self.assertEqual(found, 0x608)

    def test_no_answer_when_most_say_otherwise(self):

        found, votes = self.ask(
            {0x10: LDRB_608, 0x20: LDRB_5E8, 0x30: LDRB_5E8},
            _field(0x608, 0, [0x10, 0x20, 0x30]),
        )

        self.assertIsNone(found)

        self.assertEqual(votes, {0x608: 1, 0x5E8: 2})

    def test_nothing_found_again(self):

        self.assertEqual(
            self.ask({}, _field(0x608, 0, [0x10])), (None, {})
        )

    def test_neighbouring_field_of_the_same_structure(self):

        # The patch turns [x26, #0xf0] into [x26, #0xe8]; this build
        # still has 0xf0 there, so 0xe8 stands, whatever instructions
        # that reach other structures say
        found, _votes = self.ask(
            {0x100: STR_F0, 0x10: STR_E8, 0x20: STR_F0, 0x30: STR_F0},
            _field(
                0xE8, 3, [0x10, 0x20, 0x30],
                replaces_displacement="0xf0",
            ),
        )

        self.assertEqual(found, 0xE8)


class ExtensionTests(unittest.TestCase):

    def setUp(self):

        import semantic

        self.extension = semantic._extension

        self.cost = semantic.ALIGNMENT_EDIT_COST

    def test_equal(self):

        self.assertEqual(self.extension("abcdefgh", "abcdefgh"), 8)

    def test_stops_where_nothing_is_in_common(self):

        self.assertEqual(self.extension("abcdefgh", "abcXYZWV"), 3)

    def test_changed_element(self):

        # One element changed: stepped over (two elements) at a cost
        self.assertEqual(
            self.extension("abcdefghijkl", "abcXefghijkl"),
            11 - self.cost,
        )

    def test_elements_removed(self):

        self.assertEqual(
            self.extension("abcdefghijklmnop", "abcghijklmnop"),
            13 - self.cost,
        )

    def test_look_alike_further_away_does_not_count(self):

        # The same stretch 40 elements further is out of reach
        far = "abc" + "X" * 40 + "defghijkl"

        self.assertEqual(self.extension("abcdefghijkl", far), 3)


if __name__ == "__main__":
    unittest.main()
