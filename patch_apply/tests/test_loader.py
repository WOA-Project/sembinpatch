import json
import os
import tempfile
import unittest

from constants import (
    SUPPORTED_FORMAT_VERSIONS,
)

from exceptions import (
    PatchLoadError,
    UnsupportedPatchError,
)

from patchloader import (
    PatchLoader,
)


def write_patch(root):

    handle, path = tempfile.mkstemp(suffix=".json")

    with os.fdopen(handle, "w", encoding="utf-8") as f:
        json.dump(root, f)

    return path


MINIMAL = {
    "format_version": 3,
    "analysis": {
        "original_sha256": "aa",
        "modified_sha256": "bb",
    },
    "data_directories": [
        {"index": 3, "virtual_address": 0x1000, "size": 16},
    ],
    "section_updates": [],
    "injection": {"pdata_additions": []},
    "patches": [
        {
            "kind": "arm64_instruction_block",
            "section": ".text",
            "start_rva": "0x1000",
            "instructions": [
                {
                    "rva": "0x1000",
                    "original_bytes": "1f2003d5",
                    "patched_bytes": "00000094",
                    "patch_target_rva": "0x1000",
                    "patch_target_section": ".patch",
                    "patch_target_offset": "0x10",
                },
                {
                    "rva": "0x1004",
                    "original_bytes": "1f2003d5",
                    "patched_bytes": "1f2003d5",
                    "patch_target_rva": None,
                },
            ],
        },
        {
            "kind": "data",
            "section": ".data",
            "file_offset": 64,
            "section_offset": "0x40",
            "original": "57",
            "patched": "56",
            "classification": "byte",
        },
        {
            "kind": "section_add",
            "section": ".patch",
            "contents": "AAAA",
            "virtual_address": 0x2000,
            "virtual_size": 3,
            "raw_size": 512,
            "characteristics": 0x60000020,
        },
    ],
}


class LoaderTests(unittest.TestCase):

    def load(self, root):

        path = write_patch(root)

        try:
            return PatchLoader().load(path)
        finally:
            os.remove(path)

    def test_minimal(self):

        db = self.load(MINIMAL)

        self.assertEqual(db.format_version, 3)

        self.assertEqual(db.block_count(), 1)

        self.assertEqual(db.instruction_count(), 2)

        self.assertEqual(db.data_count(), 1)

        self.assertEqual(db.section_count(), 1)

        self.assertEqual(db.original_sha256, "aa")

        first, second = db.block_instructions(0)

        self.assertEqual(first.patch_target_section, ".patch")

        self.assertEqual(first.patch_target_offset, 0x10)

        self.assertEqual(second.index_in_block, 1)

        self.assertIsNone(second.patch_target_rva)

        self.assertEqual(db.data_patches[0].section_offset, 0x40)

        self.assertEqual(db.sections[0].contents, b"\0\0\0")

        self.assertEqual(db.data_directories[0].size, 16)

        self.assertEqual(db.relocation_changes, [])

        self.assertIsNone(db.address_map)

        self.assertIsNone(db.relocation_table)

    def test_supported_versions(self):

        self.assertEqual(set(SUPPORTED_FORMAT_VERSIONS), {3})

    def test_relocation_entries(self):

        add = {
            "kind": "relocation_add",
            "section": ".data",
            "offset": 0x40,
            "reloc_type": 10,
        }

        remove = {
            "kind": "relocation_remove",
            "section": ".data",
            "offset": 0x48,
            "reloc_type": 10,
        }

        root = dict(
            MINIMAL,
            patches=MINIMAL["patches"] + [add, remove],
        )

        db = self.load(root)

        self.assertEqual(db.relocation_changes, [add, remove])

        # They are not in-place patches
        self.assertEqual(db.data_count(), 1)

        self.assertEqual(db.block_count(), 1)

        self.assertEqual(db.section_count(), 1)

    def test_root_tables(self):

        address_map = {"version": 1, "data": ""}

        table = {
            "section": ".patch",
            "section_offset": 16,
            "size": 12,
            "at_end": True,
        }

        db = self.load(
            dict(
                MINIMAL,
                address_map=address_map,
                relocation_table=table,
            )
        )

        self.assertEqual(db.address_map, address_map)

        self.assertEqual(db.relocation_table, table)

    def test_pointer_data_patch(self):

        pointer = {
            "original": {"rva": "0x3000", "section": ".data"},
            "patched": None,
        }

        entry = {
            "kind": "data",
            "section": ".data",
            "file_offset": 128,
            "section_offset": "0x80",
            "original": "0030004001000000",
            "patched": "0000000000000000",
            "classification": "pointer",
            "pointer": pointer,
        }

        db = self.load(dict(MINIMAL, patches=[entry]))

        patch = db.data_patches[0]

        self.assertEqual(patch.classification, "pointer")

        self.assertEqual(len(patch.original), 8)

        self.assertEqual(patch.entry["pointer"], pointer)

    def test_rejects_other_versions(self):

        for version in (None, 1, 2, 4):

            root = dict(MINIMAL, format_version=version)

            with self.assertRaises(PatchLoadError):
                self.load(root)

    def test_rejects_unknown_kind(self):

        root = dict(
            MINIMAL,
            patches=[{"kind": "section_remove", "section": "X"}],
        )

        with self.assertRaises(UnsupportedPatchError):
            self.load(root)

    def test_rejects_malformed_entry(self):

        root = dict(
            MINIMAL,
            patches=[{"kind": "data", "section": ".data"}],
        )

        with self.assertRaises(PatchLoadError):
            self.load(root)

    def test_rejects_missing_file(self):

        with self.assertRaises(PatchLoadError):
            PatchLoader().load("does-not-exist.json")


if __name__ == "__main__":
    unittest.main()
