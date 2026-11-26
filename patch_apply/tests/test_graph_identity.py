# Tests of the pointer-graph identity (patch_gen/graphid.py) and of the
# way resolve_address combines it with the older rules.
#
# They need the generated 8350 patch in ../patches (its base driver
# lies next to it); skipped when absent.

import json
import os
import unittest

from tests import PROJECT


PATCHES = os.path.join(PROJECT, os.pardir, "patches")

PATCH = os.path.join(PATCHES, "qcpep8350.patch.json")
BASE = os.path.join(PATCHES, "qcpep8350.patch.original.sys")

HAVE_FILES = os.path.exists(PATCH) and os.path.exists(BASE)


@unittest.skipUnless(HAVE_FILES, "generated 8350 patch not present")
class GraphIdentityTests(unittest.TestCase):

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

        cls.external = {}

        for relocation in cls.patch["injection"]["relocations"]:

            description = relocation["target"]

            if not description.get("internal"):
                cls.external[int(description["rva"], 16)] = description

    def test_record_is_in_the_patch_file(self):

        record = self.patch["graph_identity"]

        self.assertIn("graphid", record)
        self.assertTrue(record["objects"])
        self.assertTrue(record["rvas"])

        self.assertIsNotNone(self.target.graph)

    def test_record_covers_every_external_target(self):

        recorded = {int(key, 16) for key in self.patch["graph_identity"]["rvas"]}

        missing = [
            hex(rva)
            for rva, description in self.external.items()
            if description.get("kind") == "data" and rva not in recorded
        ]

        self.assertEqual(missing, [])

    def test_base_build_maps_onto_itself(self):

        # Against the build it was made from, an identity can only
        # designate the same address, and nearly all must resolve
        answered = 0

        for rva in self.external:

            found = self.target.graph_location(rva)

            if found is None:
                continue

            answered += 1

            self.assertEqual(found, rva, hex(rva))

        self.assertGreater(answered, len(self.external) * 0.95)

    def test_every_external_target_resolves(self):

        for rva, description in self.external.items():

            found = self.target.resolve_address(description, equivalent=True)

            self.assertIsNotNone(found, hex(rva))
            self.assertEqual(found[0], rva, hex(rva))

    def test_another_record_version_is_ignored(self):

        import semantic

        record = dict(self.patch["graph_identity"])

        record["graphid"] = -1

        target = semantic.TargetAnalysis(
            self.target.data,
            self.patch["address_map"],
            record,
        )

        self.assertIsNone(target.graph)


class _Stub:
    """
    resolve_address with its three sources replaced: the older rules,
    the pointer graph and the address map.
    """

    def __init__(self, rules, graph, mapped):

        import semantic

        self.conflicts = {}

        self._rules = rules
        self._graph = graph
        self._mapped = mapped

        self.resolve_address = (
            semantic.TargetAnalysis.resolve_address.__get__(self)
        )

    def _resolve_address(self, description, equivalent=False):
        return self._rules

    def graph_location(self, rva):
        return self._graph

    def translate(self, rva, interpolate=True):
        return self._mapped


class CombinationTests(unittest.TestCase):

    DATA = {"kind": "data", "rva": "0x1000"}

    def resolve(self, rules, graph, mapped=None, equivalent=False):

        stub = _Stub(rules, graph, mapped)

        return stub.resolve_address(self.DATA, equivalent), stub

    def test_rules_alone(self):

        found, _ = self.resolve((0x2000, "object_signature"), None)

        self.assertEqual(found, (0x2000, "object_signature"))

    def test_graph_fills_a_gap(self):

        found, _ = self.resolve(None, 0x3000)

        self.assertEqual(found, (0x3000, "graph_identity"))

    def test_agreement_keeps_the_rule(self):

        found, _ = self.resolve((0x2000, "referrer"), 0x2000)

        self.assertEqual(found, (0x2000, "referrer"))

    def test_disagreement_is_refused(self):

        found, stub = self.resolve((0x2000, "object_signature"), 0x3000)

        self.assertIsNone(found)
        self.assertIn(0x1000, stub.conflicts)

    def test_disagreement_with_the_map_on_neither_side_is_refused(self):

        found, _ = self.resolve(
            (0x2000, "object_signature"),
            0x3000,
            (0x4000, "pointer", 0.9),
        )

        self.assertIsNone(found)

    def test_two_against_one(self):

        found, stub = self.resolve(
            (0x2000, "object_signature"),
            0x3000,
            (0x3000, "pointer", 0.9),
        )

        self.assertEqual(found, (0x3000, "graph_identity_and_pointer"))
        self.assertEqual(stub.conflicts, {})

    def test_map_based_rule_is_not_outvoted_by_the_map(self):

        # The rule's own answer came from the address map: the map is
        # then not a third opinion
        found, _ = self.resolve(
            (0x2000, "address_map_unique_window"),
            0x3000,
            (0x3000, "pointer", 0.9),
        )

        self.assertIsNone(found)

    def test_identical_copy_gives_way_to_the_graph(self):

        found, _ = self.resolve(
            (0x2000, "object_signature_copy"),
            0x3000,
            equivalent=True,
        )

        self.assertEqual(found, (0x3000, "graph_identity"))

    def test_code_is_left_to_the_rules(self):

        stub = _Stub((0x2000, "address_map_function"), 0x3000, None)

        found = stub.resolve_address({"kind": "code", "rva": "0x1000"})

        self.assertEqual(found, (0x2000, "address_map_function"))


if __name__ == "__main__":
    unittest.main()
