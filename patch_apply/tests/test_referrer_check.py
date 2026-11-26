# Tests of the check of a weakly placed data address against the
# functions that refer to it (TargetAnalysis._checked_by_referrers).
#
# Found with a patch made from the oldest qcpep8180 build: a variable
# in uninitialized data was placed at "its neighbour + 8" in builds
# that had gained another variable in between.

import types
import unittest

import tests  # noqa: F401  (sets the module path)


def _target(refs, pairs={0x1000: (0x5000, "call_order")}):
    """
    A TargetAnalysis with one function at 0x5000 whose instructions
    refer to the given addresses: {offset in the function: address}.
    """

    import semantic

    target = semantic.TargetAnalysis.__new__(semantic.TargetAnalysis)

    body = [
        {"rva": 0x5000 + 4 * i, "ref": refs.get(4 * i)}
        for i in range(64)
    ]

    function = {
        "start": 0x5000,
        "section": ".text",
        "first_index": 0,
        "end_index": len(body),
    }

    target.map = types.SimpleNamespace(function=pairs.get)

    target.an = types.SimpleNamespace(
        disassembly={".text": body},
        function_at=lambda rva: function if rva == 0x5000 else None,
    )

    return target


DESCRIPTION = {
    "kind": "data",
    "rva": "0x90008",
    "referenced_by": [
        {"function_start_rva": "0x1000", "function_offset": "0x74"}
    ],
}


class ReferrerCheckTests(unittest.TestCase):

    def check(self, refs, mapped=(0x80008, "object_offset", 0.7), **kw):

        return _target(refs, **kw)._checked_by_referrers(
            DESCRIPTION, mapped
        )

    def test_referring_function_agrees(self):

        self.assertEqual(
            self.check({0x74: 0x80008}),
            (0x80008, "address_map_object_offset"),
        )

    def test_variable_added_in_between(self):

        # The function refers to the next address, at the same offset
        self.assertEqual(
            self.check({0x74: 0x80010}),
            (0x80010, "referring_function"),
        )

    def test_function_moved_one_answer(self):

        self.assertEqual(
            self.check({0x80: 0x80010}),
            (0x80010, "referring_function"),
        )

    def test_several_addresses_none_at_the_offset(self):

        self.assertIsNone(self.check({0x60: 0x80000, 0x80: 0x80010}))

    def test_several_addresses_one_at_the_offset(self):

        self.assertEqual(
            self.check({0x60: 0x80000, 0x74: 0x80010}),
            (0x80010, "referring_function"),
        )

    def test_function_refers_to_nothing_near(self):

        self.assertEqual(
            self.check({0x74: 0x10000}),
            (0x80008, "address_map_object_offset"),
        )

    def test_certain_placement_is_not_questioned(self):

        self.assertEqual(
            self.check(
                {0x74: 0x80010},
                mapped=(0x80008, "code_reference", 0.92),
            ),
            (0x80008, "address_map_code_reference"),
        )

    def test_function_without_counterpart(self):

        self.assertEqual(
            self.check({0x74: 0x80010}, pairs={}),
            (0x80008, "address_map_object_offset"),
        )


if __name__ == "__main__":
    unittest.main()
