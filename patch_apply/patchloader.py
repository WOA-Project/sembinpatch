# patchloader.py

from __future__ import annotations

import base64
import json
from pathlib import Path

from constants import (
    JSON_KIND_DATA,
    JSON_KIND_INSTRUCTION_BLOCK,
    JSON_KIND_JUMP_TABLE,
    JSON_KIND_OVERLAY,
    JSON_KIND_SECTION_ADD,
    SUPPORTED_FORMAT_VERSIONS,
)

from exceptions import (
    PatchLoadError,
    UnsupportedPatchError,
)

from patchmodel import (
    DataDirectory,
    DataPatch,
    InstructionPatch,
    PatchDatabase,
    SectionAdd,
    OverlayPatch,
)

from utils import (
    hex_to_bytes,
)


def _hex_int(value):

    if value is None:
        return None

    if isinstance(value, int):
        return value

    return int(value, 16)


class PatchLoader:
    """
    Loads patch JSON into a PatchDatabase.
    """

    def load(
        self,
        path: str | Path,
    ) -> PatchDatabase:

        try:

            with open(
                path,
                "r",
                encoding="utf-8",
            ) as f:

                root = json.load(f)

        except Exception as e:
            raise PatchLoadError(
                f"Failed to load patch file: {e}"
            ) from e

        if not isinstance(root, dict):

            raise PatchLoadError(
                "Unsupported patch JSON structure"
            )

        version = root.get("format_version")

        if version not in SUPPORTED_FORMAT_VERSIONS:

            raise PatchLoadError(
                f"Unsupported patch format version {version!r}; "
                f"this tool reads "
                f"{sorted(SUPPORTED_FORMAT_VERSIONS)}. "
                f"Regenerate the patch with patchgen."
            )

        patch_entries = root.get("patches")

        if not isinstance(
            patch_entries,
            list
        ):
            raise PatchLoadError(
                "'patches' must be a list"
            )

        db = PatchDatabase()

        db.format_version = version

        db.preserve_sections = root.get(
            "preserve_sections",
            [],
        )

        db.size_of_image = root.get(
            "size_of_image"
        )

        db.data_directories = [
            DataDirectory(
                index=entry["index"],
                virtual_address=entry["virtual_address"],
                size=entry["size"],
            )
            for entry in root.get(
                "data_directories",
                [],
            )
        ]

        db.size_of_code = root.get(
            "size_of_code"
        )

        db.size_of_initialized_data = root.get(
            "size_of_initialized_data"
        )

        db.size_of_uninitialized_data = root.get(
            "size_of_uninitialized_data"
        )

        db.checksum = root.get(
            "checksum"
        )

        db.section_updates = root.get(
            "section_updates",
            [],
        )

        db.injection = root.get(
            "injection"
        )

        db.address_map = root.get("address_map")

        db.graph_identity = root.get("graph_identity")

        db.relocation_table = root.get("relocation_table")

        analysis = root.get("analysis", {})

        db.original_sha256 = analysis.get(
            "original_sha256"
        )

        db.patched_sha256 = analysis.get(
            "modified_sha256"
        )

        try:

            for entry in patch_entries:

                kind = entry.get("kind")

                if kind == JSON_KIND_INSTRUCTION_BLOCK:

                    self._load_instruction_block(
                        entry,
                        db,
                    )

                elif kind == JSON_KIND_DATA:

                    self._load_data_patch(
                        entry,
                        db,
                    )

                elif kind == JSON_KIND_SECTION_ADD:

                    self._load_section_add(
                        entry,
                        db,
                    )

                elif kind == JSON_KIND_OVERLAY:

                    db.overlay_patch = (
                        OverlayPatch(
                            contents=base64.b64decode(
                                entry["contents"]
                            ),
                            original_size=entry[
                                "original_size"
                            ],
                            patched_size=entry[
                                "patched_size"
                            ],
                        )
                    )

                elif kind == JSON_KIND_JUMP_TABLE:

                    self._load_jump_table(
                        entry,
                        db,
                    )

                elif kind in ("relocation_add", "relocation_remove"):

                    db.relocation_changes.append(entry)

                else:

                    raise UnsupportedPatchError(
                        f"Unsupported patch kind: {kind}"
                    )

        except (KeyError, ValueError, TypeError) as e:

            raise PatchLoadError(
                f"Malformed patch entry: {e!r}"
            ) from e

        return db

    def _load_instruction_block(
        self,
        entry,
        db: PatchDatabase,
    ):

        instructions = entry.get(
            "instructions",
            [],
        )

        if not isinstance(
            instructions,
            list,
        ) or not instructions:
            raise PatchLoadError(
                "Instruction block "
                "contains invalid instructions"
            )

        block_index = len(db.blocks)

        db.blocks.append(entry)

        for position, insn in enumerate(instructions):

            db.instruction_patches.append(
                InstructionPatch(
                    rva=int(
                        insn["rva"],
                        16,
                    ),

                    original=hex_to_bytes(
                        insn[
                            "original_bytes"
                        ]
                    ),

                    patched=hex_to_bytes(
                        insn[
                            "patched_bytes"
                        ]
                    ),

                    patch_target_rva=_hex_int(
                        insn.get("patch_target_rva")
                    ),

                    patch_target_section=insn.get(
                        "patch_target_section"
                    ),

                    patch_target_offset=_hex_int(
                        insn.get("patch_target_offset")
                    ),

                    context_fingerprint=insn.get(
                        "context_fingerprint"
                    ),

                    context_bytes_fingerprint=insn.get(
                        "context_bytes_fingerprint"
                    ),

                    instruction_context_before=insn.get(
                        "instruction_context_before",
                        [],
                    ),

                    instruction_context_after=insn.get(
                        "instruction_context_after",
                        [],
                    ),

                    instruction_bytes_before=insn.get(
                        "instruction_bytes_before",
                        [],
                    ),

                    instruction_bytes_after=insn.get(
                        "instruction_bytes_after",
                        [],
                    ),

                    block_index=block_index,

                    index_in_block=position,

                    entry=insn,
                )
            )

    def _load_jump_table(
        self,
        entry,
        db: PatchDatabase,
    ):

        size = entry["entry_size"]

        if size not in (1, 2, 4) or not entry["entries"]:
            raise PatchLoadError(
                "Jump table patch with invalid entries"
            )

        count = entry["count"]

        def is_index(value):

            return (
                isinstance(value, int)
                and not isinstance(value, bool)
                and 0 <= value < count
            )

        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            raise PatchLoadError(
                "Jump table patch with an invalid number of entries"
            )

        for key in ("rva", "signed", "bias"):
            entry[key]

        #
        # Which entries share their code, before and after the patch
        #

        for key in ("partition", "patched_partition"):

            classes = entry[key]

            if (
                not isinstance(classes, list)
                or len(classes) != count
                or not all(is_index(c) for c in classes)
            ):
                raise PatchLoadError(
                    f"Jump table patch with an invalid {key}"
                )

        for key in ("default_entries", "patched_default_entries"):

            if not isinstance(entry[key], list) or not all(
                is_index(i) for i in entry[key]
            ):
                raise PatchLoadError(
                    f"Jump table patch with invalid {key}"
                )

        indexes = [changed["index"] for changed in entry["entries"]]

        if not all(is_index(i) for i in indexes) or len(
            set(indexes)
        ) != len(indexes):
            raise PatchLoadError(
                "Jump table patch with an invalid entry"
            )

        before = entry["partition"]
        after = entry["patched_partition"]

        for changed in entry["entries"]:

            index = changed["index"]

            same_as = changed["same_as"]

            if (
                len(hex_to_bytes(changed["original"])) != size
                or len(hex_to_bytes(changed["patched"])) != size
                or changed["original"] == changed["patched"]
                or not isinstance(changed["file_offset"], int)
                or not isinstance(same_as, list)
                or not all(is_index(j) for j in same_as)
            ):
                raise PatchLoadError(
                    "Jump table patch with an invalid entry"
                )

            #
            # same_as: entries of the original table that lead where
            # this one leads after the patch. They share their code
            # before the patch, this entry was not among them, and
            # those the patch leaves alone share it with this entry
            # afterwards. An entry sent to the default is among the
            # default's afterwards.
            #

            if (
                index in same_as
                or len({before[j] for j in same_as}) > 1
                or any(before[j] == before[index] for j in same_as)
                or any(
                    after[j] != after[index]
                    for j in same_as
                    if j not in indexes
                )
                or bool(changed.get("to_default")) != (
                    index in entry["patched_default_entries"]
                )
            ):
                raise PatchLoadError(
                    f"Jump table patch whose entry {index} contradicts "
                    f"the table it describes"
                )

        if not entry["dispatch"].get("instructions"):
            raise PatchLoadError(
                "Jump table patch without its dispatch code"
            )

        #
        # The dispatch is what the switch is found by in another
        # build, so it has to be this table's: its first instruction
        # is the ADR that forms the table's address (patchgen writes
        # it so), and the patch does not change it. The entries lie
        # in the table.
        #

        table_rva = int(entry["rva"], 16)

        try:

            first = entry["dispatch"]["instructions"][0]

            word = int.from_bytes(
                hex_to_bytes(first["original_bytes"]), "little"
            )

            at = int(first["rva"], 16)

            unchanged = all(
                ins["original_bytes"] == ins["patched_bytes"]
                for ins in entry["dispatch"]["instructions"]
            )

            entries_in_table = all(
                int(changed["rva"], 16) == table_rva + changed["index"] * size
                for changed in entry["entries"]
                if "rva" in changed
            )

        except (KeyError, TypeError, ValueError, IndexError) as e:

            raise PatchLoadError(
                f"Jump table patch with an invalid dispatch: {e}"
            ) from e

        destination = None

        if (word & 0x9F000000) == 0x10000000:

            # ADR: immhi:immlo, signed, from the instruction itself
            offset = (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3)

            if offset & (1 << 20):
                offset -= 1 << 21

            destination = at + offset

        if destination != table_rva or not unchanged:
            raise PatchLoadError(
                f"Jump table patch at {entry['rva']} whose dispatch "
                f"code (recorded at {first['rva']}) is not that "
                f"table's: "
                + (
                    "the patch changes it"
                    if not unchanged
                    else "it does not start with an ADR"
                    if destination is None
                    else f"it leads to the table at 0x{destination:x}"
                )
            )

        if not entries_in_table:
            raise PatchLoadError(
                f"Jump table patch at {entry['rva']} with an entry "
                f"that is not at its place in the table"
            )

        db.jump_tables.append(entry)

    def _load_data_patch(
        self,
        entry,
        db: PatchDatabase,
    ):

        db.data_patches.append(
            DataPatch(
                file_offset=entry[
                    "file_offset"
                ],

                original=hex_to_bytes(
                    entry["original"]
                ),

                patched=hex_to_bytes(
                    entry["patched"]
                ),

                section=entry.get("section"),

                section_offset=_hex_int(
                    entry.get("section_offset")
                ),

                context_before=hex_to_bytes(
                    entry.get(
                        "context_before",
                        "",
                    )
                ),

                context_after=hex_to_bytes(
                    entry.get(
                        "context_after",
                        "",
                    )
                ),

                classification=entry.get(
                    "classification"
                ),

                entry=entry,
            )
        )

    def _load_section_add(
        self,
        entry,
        db: PatchDatabase,
    ):

        contents = base64.b64decode(
            entry["contents"]
        )

        db.sections.append(

            SectionAdd(

                name=entry["section"],

                contents=contents,

                virtual_address=entry.get(
                    "virtual_address"
                ),

                raw_offset=entry.get(
                    "raw_offset"
                ),

                virtual_size=entry[
                    "virtual_size"
                ],

                raw_size=entry[
                    "raw_size"
                ],

                characteristics=entry[
                    "characteristics"
                ],

            )

        )
