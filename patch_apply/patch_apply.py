# patch_apply.py

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import traceback

from constants import (
    AMBIGUITY_MARGIN,
    EXIT_APPLY_ERROR,
    EXIT_INTERNAL_ERROR,
    EXIT_LOAD_ERROR,
    EXIT_SUCCESS,
    EXIT_VALIDATION_ERROR,
    MIN_CONFIDENCE,
    PATCH_ENGINE_NAME,
    PATCH_ENGINE_VERSION,
)

from exceptions import (
    PatchApplyError,
    PatchError,
    PatchLoadError,
    PatchValidationError,
)

from injector import (
    Injector,
    append_pdata,
    is_pdata_append,
    plan_layout,
)

from operations import (
    DataPatchOperation,
    InstructionPatchOperation,
    TableEntryOperation,
)

from patchloader import (
    PatchLoader,
)

from patchmodel import (
    PatchState,
    Resolution,
    ResolutionStatus,
)

from pe_rebuilder import (
    DIRECTORY_SECURITY,
    PERebuilder,
)

from report import (
    ReportGenerator,
)

import struct

import arm64
import relocs

from registers import (
    _decode,
    _registers_of,
    identity_contradiction,
    renaming_evidence,
)

from utils import (
    read_binary,
)

from validator import (
    PatchValidator,
)


#
# Operations
#

# Share of the original's functions that has to be found in the target
# before the patches are looked for. Builds of the same driver measured
# 0.88 and more; drivers of another platform 0.23 and less.
MIN_FUNCTION_MATCH = 0.3


def build_exact_operations(
    db,
    rebuilder,
):
    """
    Every patch at the address recorded in the patch file.
    """

    operations = []

    for patch in db.instruction_patches:

        operations.append(
            InstructionPatchOperation(
                patch,
                rebuilder.rva_to_offset(
                    patch.rva
                ),
            )
        )

    for patch in db.data_patches:

        operations.append(
            DataPatchOperation(
                patch
            )
        )

    for table in db.jump_tables:

        for entry in table["entries"]:

            operations.append(
                TableEntryOperation(
                    entry["file_offset"],
                    bytes.fromhex(entry["original"]),
                    bytes.fromhex(entry["patched"]),
                    int(entry["rva"], 16),
                )
            )

    return operations


# Bits of an instruction that may differ between two builds without
# changing what a patch written for one does to the other: the
# displacement of a load / store with an unsigned offset.
_DISPLACEMENT_BITS = 0x003FFC00


def rename_registers(target, patch, rva, loose, block):
    """
    The patched instruction for a build that has the recorded original
    instruction with other registers at rva: (bytes, renaming, text).
    ValueError with the reason where that cannot be done safely.
    """

    entry = patch.entry

    if block is None or len(block["instructions"]) != 1:
        raise ValueError(
            "the patch replaces several instructions together"
        )

    if loose:
        raise ValueError(
            "the instruction also differs in a displacement"
        )

    if (
        entry.get("moved_from") is not None
        or entry.get("patched_reference") is not None
        or entry.get("field")
        or entry.get("patch_target_section") is not None
    ):
        raise ValueError(
            "the patched instruction depends on an address or on "
            "code written for the registers of the patch's base"
        )

    ins = target.instruction_at(rva)

    original = arm64.word(patch.original)
    patched = arm64.word(patch.patched)
    found = arm64.word(bytes.fromhex(ins["bytes"]))

    word, renaming = arm64.transplant_registers(original, patched, found)

    agrees, text = renaming_evidence(target, entry, rva, renaming)

    if not agrees:
        raise ValueError(text)

    return (
        arm64.pack(word),
        {
            f"x{old}": f"x{new}"
            for old, new in sorted(renaming.items())
            if old != new
        },
        text,
    )


def check_replaced_instruction(
    target,
    patch,
    rva,
    loose,
    block=None,
    quiet=False,
):
    """
    The instruction about to be replaced was matched by its canonical
    text, in which registers are renamed. Make sure it is the recorded
    instruction, apart from position-dependent fields (and, for a loose
    match, a memory displacement): the patched bytes were written for
    those registers.

    Where this build keeps the value in another register and the patch
    only changes a constant of the instruction, the constant is changed
    in this build's instruction: returns (bytes to write, {register of
    the patch: register here}). None when the recorded bytes apply.
    """

    ins = target.instruction_at(rva)

    recorded = patch.entry.get("original_masked_bytes")

    if ins is None or recorded is None:
        return None

    actual = int(ins["masked"], 16)

    expected = int(recorded, 16)

    if actual == expected:

        #
        # The recorded instruction, registers included. Where the
        # code next to it keeps another value in one of them than
        # the patch's base does, it is the same word on another
        # variable (the place was found by text that does not tell
        # registers apart)
        #

        contradiction = identity_contradiction(target, patch.entry, rva)

        if contradiction is not None:

            raise PatchValidationError(
                f"RVA 0x{rva:x}: this build has the instruction of "
                f"the original binary here ({ins['mnemonic']} "
                f"{ins['op_str']}), but for another variable; the "
                f"patch cannot be placed here: {contradiction}"
            )

        return None

    # Hex strings are in file order (little endian)
    a = int.from_bytes(bytes.fromhex(ins["masked"]), "little")
    e = int.from_bytes(bytes.fromhex(recorded), "little")

    #
    # A branch that is replaced: where it went does not matter, and
    # in a function that changed it goes a different distance
    #

    for is_branch, bits in (
        (arm64.is_branch26, 0x03FFFFFF),
        (arm64.is_branch19, 0x00FFFFE0),
        (arm64.is_branch14, 0x0007FFE0),
    ):

        if is_branch(a) and is_branch(e) and a & ~bits == e & ~bits:
            return None

    if a & ~_DISPLACEMENT_BITS == e & ~_DISPLACEMENT_BITS and (
        # Low 12 bits of an address formed with ADRP
        "#LO12" in ins["canonical"]
        or (loose and arm64.is_load_store_unsigned(a))
    ):
        return None

    try:

        written, renaming, text = rename_registers(
            target, patch, rva, loose, block
        )

    except ValueError as error:

        raise PatchValidationError(
            f"RVA 0x{rva:x}: this build has the same instruction as the "
            f"original binary but with other registers "
            f"({ins['mnemonic']} {ins['op_str']}); the patch cannot be "
            f"transplanted here: {error}"
        ) from error

    if not quiet:

        decoded = _decode(written.hex())

        print(
            f"RVA 0x{rva:x}: {text}; {ins['mnemonic']} {ins['op_str']} "
            f"becomes {decoded[0]} {decoded[1]}"
        )

    return (written, renaming)


def check_branch_destination(target, patch, rva, block, patched):
    """
    A patched branch into code the base has was pointed at that code
    in this build (Injector.retarget_patched), and the place of the
    block was found on its own. The two have to fit together:

    - a patch that replaces a branch by a branch to the same place
      (another condition, say) keeps the destination, so the branch
      found here has to go where the patched one was pointed;
    - a branch that stayed inside the block's function in the base
      stays inside the function that holds the place here.

    Otherwise one of the two is not the place the patch means, and
    nothing says which.
    """

    reference = patch.entry.get("patched_reference")

    if (
        reference is None
        or reference.get("kind") != "branch"
        or reference["target"].get("internal")
        or len(patched) != 4
    ):
        return

    destination = arm64.branch_target(arm64.word(patched), rva)

    if destination is None:
        return

    ins = target.instruction_at(rva)

    if ins is not None and len(patch.original) == 4:

        was = arm64.branch_target(arm64.word(patch.original), patch.rva)

        becomes = arm64.branch_target(arm64.word(patch.patched), patch.rva)

        here = arm64.branch_target(
            arm64.word(bytes.fromhex(ins["bytes"])), rva
        )

        if (
            was is not None
            and was == becomes
            and here is not None
            and here != destination
        ):

            raise PatchValidationError(
                f"RVA 0x{rva:x}: the patch replaces a branch by a "
                f"branch to the same place, but the branch of this "
                f"build ({ins['mnemonic']} {ins['op_str']}) goes to "
                f"0x{here:x} and the place the patch's branch goes to "
                f"was found at 0x{destination:x}; the patch cannot be "
                f"placed here with certainty"
            )

    function = (block or {}).get("function") or {}

    if (
        function.get("start_rva") is not None
        and reference["target"].get("function_start_rva")
        == function["start_rva"]
    ):

        holding = target.an.function_at(rva)

        reached = target.an.function_at(destination)

        if (
            holding is not None
            and reached is not None
            and holding["start"] != reached["start"]
        ):

            raise PatchValidationError(
                f"RVA 0x{rva:x}: the patched branch stays inside its "
                f"function in the patch's base, but here it would go "
                f"from the function at 0x{holding['start']:x} to "
                f"0x{destination:x} in the function at "
                f"0x{reached['start']:x}; the patch cannot be placed "
                f"here with certainty"
            )


def note_register_renamings(db, target, block_resolutions):
    """
    Record on each resolution the registers its patch is renamed to
    in this build, for the report. A place that cannot take the patch
    is refused later, when the operations are built.
    """

    for index, resolution in enumerate(block_resolutions):

        if resolution.status is not ResolutionStatus.RESOLVED:
            continue

        block = db.blocks[index]

        for patch in db.block_instructions(index):

            rva = resolution.rva + 4 * patch.index_in_block

            try:

                renamed = check_replaced_instruction(
                    target,
                    patch,
                    rva,
                    "loose_match" in resolution.methods,
                    block,
                    quiet=True,
                )

            except PatchValidationError:
                continue

            if renamed is not None:

                resolution.registers = renamed[1]

                resolution.written = renamed[0].hex()


def translate_field(resolver, block, resolution, patch, rva, patched):
    """
    The patched instruction with the offset that the structure field
    it reaches has in this build (patchgen records, for such an
    instruction, where else the original reaches that field).

    The recorded offset is kept where every instruction of this build
    that reaches the field says so, or where none could be asked and
    nothing shows that the structure changed. Refused where they
    disagree, or where the structure changed around the block and the
    field cannot be found.
    """

    field = patch.entry.get("field")

    if not field or len(patched) != 4:
        return patched

    recorded = int(field["displacement"], 16)

    found, votes = resolver.field_displacement(
        block,
        resolution.rva,
        patch.index_in_block,
        field,
    )

    if found is None:

        if votes:

            said = ", ".join(
                f"0x{d:x} ({n})" for d, n in sorted(votes.items())
            )

            raise PatchValidationError(
                f"RVA 0x{rva:x}: the patch reaches a structure field "
                f"at offset 0x{recorded:x}; the instructions of this "
                f"build that reach it do not agree on its offset "
                f"here: {said}"
            )

        if "loose_match" in resolution.methods:

            raise PatchValidationError(
                f"RVA 0x{rva:x}: the patch reaches a structure field "
                f"at offset 0x{recorded:x}; the structure differs in "
                f"this build and nothing shows where that field is"
            )

        return patched

    if found == recorded:
        return patched

    w = arm64.word(patched)

    scaled = found >> field["size"]

    if scaled << field["size"] != found or scaled > 0xFFF:

        raise PatchValidationError(
            f"RVA 0x{rva:x}: the structure field at offset "
            f"0x{recorded:x} is at 0x{found:x} in this build, which "
            f"this instruction cannot reach"
        )

    print(
        f"RVA 0x{rva:x}: structure field 0x{recorded:x} is at "
        f"0x{found:x} in this build "
        f"({sum(votes.values())} instructions say so)"
    )

    return arm64.pack((w & 0xFFC003FF) | (scaled << 10))


def uncovered_occurrences(db, target, block_resolutions):
    """
    Instructions of this build that are equal to instructions the
    patch changes wherever they occur in its base, and that no patch
    was placed on: [(rva, text)].

    A patch describes the instructions it changes, not what the change
    is for. A build that uses the same instruction in code the base
    does not have keeps it; this at least says so.
    """

    groups = {}

    for index, block in enumerate(db.blocks):

        key = tuple(
            ins.get("original_masked_bytes")
            for ins in block["instructions"]
        )

        if None not in key:
            groups.setdefault(key, []).append(index)

    by_masked = target.an.code.by_key.get("masked", {})

    found = []

    for key, indexes in groups.items():

        # Only where the patch changes every occurrence in its base
        if any(
            db.blocks[i].get("strength", {}).get("block_bytes_matches")
            != len(indexes)
            for i in indexes
        ):
            continue

        placed = {
            block_resolutions[i].rva
            for i in indexes
            if block_resolutions[i].rva is not None
        }

        for name, i in by_masked.get(key[0], []):

            instructions = target.an.disassembly[name][i:i + len(key)]

            if (
                tuple(ins["masked"] for ins in instructions) == key
                and instructions[0]["rva"] not in placed
            ):
                found.append((
                    instructions[0]["rva"],
                    f"{instructions[0]['mnemonic']} "
                    f"{instructions[0]['op_str']}",
                ))

    return sorted(found)


def build_resolved_operations(
    db,
    rebuilder,
    injector,
    block_resolutions,
    data_resolutions,
    target,
    resolver=None,
    table_resolutions=(),
):
    """
    Every patch at the address it was found at in the target, with
    branches into the added sections re-encoded (PA-08).
    """

    operations = []

    #
    # Entries of jump tables: the values worked out for this build's
    # table when the switch was found (SemanticResolver.
    # resolve_jump_table)
    #

    for resolution in table_resolutions:

        if resolution.status is not ResolutionStatus.RESOLVED:
            continue

        for entry in resolution.details["entries"]:

            rva = int(entry["rva"], 16)

            operations.append(
                TableEntryOperation(
                    rebuilder.rva_to_offset(rva),
                    bytes.fromhex(entry["original"]),
                    bytes.fromhex(entry["patched"]),
                    rva,
                )
            )

    # Pointer slots that become / stop being relocated
    relocation_changes = {"add": set(), "remove": set()}

    for index, resolution in enumerate(block_resolutions):

        if resolution.status is not ResolutionStatus.RESOLVED:
            continue

        block = db.blocks[index]

        for patch in db.block_instructions(index):

            rva = resolution.rva + 4 * patch.index_in_block

            offset = rebuilder.rva_to_offset(rva)

            moved_from = patch.entry.get("moved_from")

            if moved_from is not None:

                # An original instruction of the block at a new
                # position: this build's own copy of it
                source = rebuilder.rva_to_offset(
                    resolution.rva + 4 * moved_from
                )

                patched = bytes(rebuilder.image[source:source + 4])

            else:

                patched = injector.retarget_patched(
                    patch,
                    rva,
                    block,
                )

                check_branch_destination(
                    target, patch, rva, block, patched
                )

                if resolver is not None:

                    patched = translate_field(
                        resolver, block, resolution, patch, rva, patched
                    )

            renamed = check_replaced_instruction(
                target,
                patch,
                rva,
                "loose_match" in resolution.methods,
                block,
            )

            if renamed is not None:

                # This build's registers, the patch's constant
                patched = renamed[0]

            operation = InstructionPatchOperation(
                patch,
                offset,
                rva=rva,
                patched=patched,
            )

            # Verified above; branch displacements and the like
            # differ from the recorded bytes in another build
            operation.original = bytes(
                rebuilder.image[offset:offset + 4]
            )

            operations.append(operation)

    for patch, resolution in zip(db.data_patches, data_resolutions):

        if resolution.status is not ResolutionStatus.RESOLVED:
            continue

        offset = rebuilder.rva_to_offset(resolution.rva)

        pointer = patch.entry.get("pointer")

        if not pointer:

            operations.append(DataPatchOperation(patch, offset))

            continue

        #
        # A pointer slot: its old value is whatever this build has
        # there (checked during resolution), its new value points at
        # the same thing as in the reference build.
        #

        patched = patch.patched

        if pointer.get("patched"):

            patched = struct.pack(
                "<Q",
                injector.image_base
                + injector._target_rva(pointer["patched"]),
            )

            relocation_changes["add"].add(resolution.rva)

        elif pointer.get("original"):

            relocation_changes["remove"].add(resolution.rva)

        operations.append(
            DataPatchOperation(
                patch,
                offset,
                original=bytes(rebuilder.image[offset:offset + 8]),
                patched=patched,
            )
        )

    return operations, relocation_changes


def check_no_overlap(
    operations,
):

    spans = sorted(
        (
            (op.file_offset, op.file_offset + len(op.original), op)
            for op in operations
        ),
        key=lambda span: span[:2],
    )

    for (_s1, end, first), (start, _e2, second) in zip(spans, spans[1:]):

        if start < end:

            raise PatchValidationError(
                f"Two patches resolve to overlapping bytes: "
                f"{first.location()} and {second.location()}"
            )


def apply_operations(
    image,
    operations,
):

    applied = 0

    for operation in operations:

        state = operation.analyze(
            image
        ).state

        if state is PatchState.UNPATCHED:

            operation.apply(
                image
            )

            applied += 1

        elif state is PatchState.UNKNOWN:

            raise PatchApplyError(
                f"Unexpected bytes at {operation.location()}"
            )

    return applied


#
# Image reconstruction
#

def rebuild_relocation_table(
    db,
    rebuilder,
    injector,
    layout,
    contents,
    relocation_changes,
):
    """
    Regenerate the base relocation table when the patch changes which
    pointers the loader has to fix up. Returns a description of where
    it went, or None when the table did not change.

    The table goes where the reference build has it (the end of an
    added section), else over the old table when it still fits, else
    into a section of its own.
    """

    table_rva, table_size = rebuilder.get_data_directory(
        relocs.DIRECTORY_BASERELOC
    )

    old_entries = []

    if table_rva and table_size:

        start = rebuilder.rva_to_offset(table_rva)

        old_entries = relocs.parse(
            bytes(rebuilder.image[start:start + table_size])
        )

    entries = set(old_entries)

    for rva in relocation_changes["remove"]:
        entries.discard((rva, relocs.IMAGE_REL_BASED_DIR64))

    for rva in relocation_changes["add"]:
        entries.add((rva, relocs.IMAGE_REL_BASED_DIR64))

    for rva in injector.relocation_slots:
        entries.add((rva, relocs.IMAGE_REL_BASED_DIR64))

    recorded = db.relocation_table

    in_added = bool(
        recorded
        and recorded.get("at_end")
        and recorded["section"] in contents
    )

    if in_added:

        # Drop the reference build's own table; it describes the
        # original binary, not this one.
        name = recorded["section"]

        contents[name] = contents[name][:recorded["section_offset"]]

    if entries == set(old_entries) and not in_added:
        return None

    table = relocs.build(entries)

    if in_added:

        offset = len(contents[name])

        contents[name] = contents[name] + table

        return {
            "rva": layout[name] + offset,
            "size": len(table),
            "where": name,
            "entries": len(entries),
        }

    section = next(
        (
            s
            for s in rebuilder.sections()
            if s.virtual_address
            <= table_rva
            < s.virtual_address + s.raw_size
        ),
        None,
    )

    if (
        section is not None
        and table_rva - section.virtual_address + len(table)
        <= section.raw_size
    ):

        start = rebuilder.rva_to_offset(table_rva)

        end = section.raw_offset + section.raw_size

        rebuilder.image[start:end] = (
            table + bytes(end - start - len(table))
        )

        rebuilder.set_section_virtual_size(
            section.name,
            table_rva - section.virtual_address + len(table),
        )

        return {
            "rva": table_rva,
            "size": len(table),
            "where": section.name,
            "entries": len(entries),
        }

    return {
        "rva": None,
        "size": len(table),
        "where": ".relocp",
        "entries": len(entries),
        "table": table,
    }


def rebuild_image(
    db,
    rebuilder,
    operations,
    layout,
    injector,
    exact,
    relocation_changes=None,
):
    """
    Apply the in-place patches, add the new sections and bring the
    headers back in line.

    exact: the target is the binary the patch was generated from, so
    the recorded header values and certificate are restored and the
    result is identical to the reference build. Otherwise the header
    values are regenerated (PA-17 to PA-19) and the image is left
    unsigned.
    """

    applied = apply_operations(
        rebuilder.image,
        operations,
    )

    #
    # The overlay (certificate table) sits where the new sections
    # have to go.
    #

    old_security = rebuilder.get_data_directory(DIRECTORY_SECURITY)

    overlay_offset = rebuilder.raw_end()

    old_overlay = bytes(rebuilder.image[overlay_offset:])

    rebuilder.strip_overlay()

    contents = injector.rebase()

    if exact:

        for section in db.sections:

            if contents[section.name] != section.contents:

                raise PatchApplyError(
                    f"Self-check failed: rebasing {section.name} "
                    f"at its recorded address changed its contents"
                )

    relocation_table = None

    unwind_entries = 0

    if not exact:

        unwind_entries = append_pdata(
            rebuilder,
            db,
            layout,
            contents,
        )

        relocation_table = rebuild_relocation_table(
            db,
            rebuilder,
            injector,
            layout,
            contents,
            relocation_changes or {"add": set(), "remove": set()},
        )

    added = []

    for section in db.sections:

        data = contents[section.name]

        resized = len(data) != len(section.contents)

        added.append(
            rebuilder.add_section(
                section.name,
                data,
                layout[section.name],
                len(data) if resized else section.virtual_size,
                len(data) if resized else section.raw_size,
                section.characteristics,
            )
        )

    if relocation_table is not None:

        if relocation_table["rva"] is None:

            # INITIALIZED_DATA | MEM_DISCARDABLE | MEM_READ
            section = rebuilder.add_section(
                relocation_table["where"],
                relocation_table["table"],
                rebuilder.image_end(),
                relocation_table["size"],
                relocation_table["size"],
                0x42000040,
            )

            added.append(section)

            relocation_table["rva"] = section.virtual_address

        rebuilder.set_data_directory(
            relocs.DIRECTORY_BASERELOC,
            relocation_table["rva"],
            relocation_table["size"],
        )

        print(
            f"Relocation table rebuilt: "
            f"{relocation_table['entries']} entries, "
            f"{relocation_table['size']} bytes in "
            f"{relocation_table['where']}"
        )

    if exact:

        for update in db.section_updates:

            unsupported = set(update) - {"section", "virtual_size"}

            if unsupported:

                raise PatchApplyError(
                    f"{update['section']}: cannot change "
                    f"{', '.join(sorted(unsupported))}"
                )

            rebuilder.set_section_virtual_size(
                update["section"],
                update["virtual_size"]["patched"],
            )

        if db.size_of_image:
            rebuilder.set_size_of_image(db.size_of_image)
        else:
            rebuilder.recalculate_size_of_image()

        if db.size_of_code is not None:
            rebuilder.set_size_of_code(db.size_of_code)

        if db.size_of_initialized_data is not None:
            rebuilder.set_size_of_initialized_data(
                db.size_of_initialized_data
            )

        if db.size_of_uninitialized_data is not None:
            rebuilder.set_size_of_uninitialized_data(
                db.size_of_uninitialized_data
            )

        for directory in db.data_directories:

            rebuilder.set_data_directory(
                directory.index,
                directory.virtual_address,
                directory.size,
            )

        overlay = (
            db.overlay_patch.contents
            if db.overlay_patch
            else old_overlay
        )

        if overlay:

            if db.overlay_patch or old_security[0] == overlay_offset:
                rebuilder.set_certificate_table(overlay)
            else:
                rebuilder.image.extend(overlay)

    else:

        #
        # No holes between sections: the memory manager does not map
        # an image that has any (the boot loader may; exact mode keeps
        # the layout of the patched driver as it is).
        #

        extended = rebuilder.close_virtual_gaps()

        if extended:
            print(
                "Virtual size extended to the next section: "
                + ", ".join(extended)
            )

        rebuilder.recalculate_size_of_image()

        rebuilder.recalculate_content_sizes(added)

        #
        # Any change invalidates the Authenticode signature; a stale
        # certificate table is worse than none.
        #

        rebuilder.clear_security_directory()

        print(
            f"Unwind entries added: {unwind_entries}"
        )

        if old_overlay:
            print(
                f"Removed {len(old_overlay)} bytes of overlay "
                f"(signature); the output must be signed again"
            )

    checksum = rebuilder.compute_pe_checksum()

    print(
        f"In-place patches applied: {applied}"
    )

    for section in added:

        print(
            f"Section {section.name:<8} "
            f"RVA 0x{section.virtual_address:x} "
            f"RAW 0x{section.raw_offset:x} "
            f"SIZE 0x{section.raw_size:x}"
        )

    print(
        f"Fixups rewritten: {len(injector.log)}"
    )

    print(
        f"Checksum: 0x{checksum:x}"
    )


def save_image(
    rebuilder,
    output_path,
):
    """
    Write through a temporary file so that a failure never leaves a
    half-written output behind.
    """

    temp_path = output_path + ".tmp"

    try:

        rebuilder.save(temp_path)

        os.replace(temp_path, output_path)

    finally:

        if os.path.exists(temp_path):
            os.remove(temp_path)


#
# Modes
#

def run_exact(
    db,
    rebuilder,
    args,
    validator,
):

    print(
        "Mode: exact (target is the binary the patch was made from)"
    )

    operations = build_exact_operations(
        db,
        rebuilder,
    )

    analysis = validator.analyze(
        rebuilder.image,
        operations,
    )

    if analysis.has_unknown or analysis.patched:

        print()
        print(ReportGenerator.full_report(db, analysis))

        raise PatchValidationError(
            "Target does not hold the expected original bytes."
        )

    if args.dry_run:

        print()
        print(ReportGenerator.full_report(db, analysis))

        return False

    layout = plan_layout(
        rebuilder,
        db.sections,
    )

    for section in db.sections:

        if layout[section.name] != section.virtual_address:

            raise PatchApplyError(
                f"{section.name}: recorded RVA "
                f"0x{section.virtual_address:x} is not available"
            )

    injector = Injector(
        db,
        layout,
        lambda description: int(description["rva"], 16),
        rebuilder.image_base,
    )

    rebuild_image(
        db,
        rebuilder,
        operations,
        layout,
        injector,
        exact=True,
    )

    save_image(rebuilder, args.output_binary)

    return True


def run_semantic(
    db,
    rebuilder,
    args,
    validator,
):

    # Imported here: only this mode needs pefile and capstone.
    from semantic import (
        SemanticResolver,
        TargetAnalysis,
    )

    print(
        "Mode: semantic (patch locations are searched in the target)"
    )

    if db.injection is None and db.sections:

        raise PatchLoadError(
            "Patch file has no injection metadata; "
            "regenerate it with patchgen."
        )

    target = TargetAnalysis(
        bytes(rebuilder.image),
        db.address_map,
        db.graph_identity,
    )

    print(
        f"Target: {len(target.functions)} functions, "
        f"{len(target.image.reloc_slots)} relocated pointers"
    )

    if target.map is not None:

        stats = target.map.statistics()

        percent = (
            100 * stats["data_bytes_matched"]
            // max(1, stats["data_bytes"])
        )

        print(
            f"Matched to the original: "
            f"{stats['functions_matched']} of "
            f"{stats['functions']} functions, "
            f"{percent}% of the data"
        )

        #
        # Another driver altogether (another platform's): nothing of
        # the patch has a place in it, and looking for every patch
        # in a large unrelated file takes very long. Builds of the
        # same driver match for the most part.
        #

        share = stats["functions_matched"] / max(1, stats["functions"])

        if share < args.min_match:

            raise PatchValidationError(
                f"the target is not a build of the driver this patch "
                f"was made from: only {stats['functions_matched']} of "
                f"its {stats['functions']} functions were found in it "
                f"({100 * share:.0f}%, at least "
                f"{100 * args.min_match:.0f}% expected); nothing was "
                f"written. --min-match lowers the limit."
            )

    resolver = SemanticResolver(
        target,
        validator,
    )

    block_resolutions = [
        resolver.resolve_block(block)
        for block in db.blocks
    ]

    data_resolutions = []

    for patch in db.data_patches:

        if is_pdata_append(db, patch):

            data_resolutions.append(
                Resolution(
                    kind="data",
                    patch_id=patch.entry.get(
                        "semantic_data_patch_id",
                        hex(patch.file_offset),
                    ),
                    status=ResolutionStatus.SKIPPED,
                    section=patch.section,
                    message="unwind entries are regenerated",
                )
            )

        else:

            data_resolutions.append(
                resolver.resolve_data(patch)
            )

    table_resolutions = resolver.resolve_jump_tables(db.jump_tables)

    resolutions = block_resolutions + data_resolutions + table_resolutions

    if args.skip_absent:

        #
        # Asked for: a patch whose instructions this build does not
        # have, in code that is otherwise there, is left out
        #

        for r in resolutions:

            if r.absent and r.status is ResolutionStatus.NOT_FOUND:

                r.status = ResolutionStatus.ABSENT

                print(
                    f"Left out: {r.patch_id} (recorded at "
                    f"0x{r.recorded_rva:x}); {r.message}"
                )


    resolver.refine(
        resolutions,
        [None] * len(block_resolutions) + list(db.data_patches),
    )

    resolver.cross_check(data_resolutions)

    note_register_renamings(db, target, block_resolutions)

    print()

    print(
        ReportGenerator.resolution_report(
            resolutions,
            verbose=args.verbose,
            limit=args.report_limit,
        )
    )

    print()

    if args.report:

        with open(args.report, "w", encoding="utf-8") as f:

            f.write(
                ReportGenerator.resolution_json(
                    resolutions,
                    {
                        "engine": PATCH_ENGINE_NAME,
                        "version": PATCH_ENGINE_VERSION,
                        "input": args.input_binary,
                        "min_confidence": validator.min_confidence,
                        "ambiguity_margin":
                            validator.ambiguity_margin,
                    },
                )
            )

    #
    # Said before a refusal too: what the patch does not cover is
    # part of judging what it would do to this build
    #

    uncovered = uncovered_occurrences(db, target, block_resolutions)

    if uncovered:

        print(
            f"\nNote: {len(uncovered)} instruction(s) of this build "
            f"equal an instruction that the patch changes wherever it "
            f"occurs in its base, in a place the patch has no change "
            f"for (code the base does not have). They are left as "
            f"they are:"
        )

        for rva, text in uncovered[:20]:
            print(f"  0x{rva:x}  {text}")

        if len(uncovered) > 20:
            print(f"  ... {len(uncovered) - 20} more")

    #
    # And what is not written because it is there: where, so that it
    # can be looked at
    #

    present = [
        r
        for r in block_resolutions + table_resolutions
        if r.status is ResolutionStatus.ALREADY_PATCHED
        and r.rva is not None
    ]

    if present:

        print(
            f"\nNote: {len(present)} code patch(es) are not written "
            f"because this build already has, at their place, what "
            f"they write:"
        )

        for r in present[:20]:

            print(
                f"  0x{r.rva:x}  (recorded at 0x{r.recorded_rva:x}, "
                f"{'jump table' if r.kind == 'jump_table' else 'instructions'})"
            )

        if len(present) > 20:
            print(f"  ... {len(present) - 20} more")

    rejected = validator.rejected(resolutions)

    if rejected:

        absent = [r for r in rejected if r.absent]

        if len(absent) == len(rejected):

            raise PatchValidationError(
                f"{len(rejected)} of {len(resolutions)} patches edit "
                f"instructions that this build does not have, in code "
                f"that is otherwise there (the patch was made for a "
                f"build that has them); nothing was written. "
                f"--skip-absent leaves those {len(rejected)} out and "
                f"applies the other "
                f"{len(resolutions) - len(rejected)}."
            )

        raise PatchValidationError(
            f"{len(rejected)} of {len(resolutions)} patches could "
            f"not be located with confidence"
            + (
                f" ({len(absent)} of them edit instructions this "
                f"build does not have)"
                if absent
                else ""
            )
            + "; nothing was written."
            + (
                f" {len(present)} other code patch(es) are already "
                f"present in this build: if it is a file this patch "
                f"was applied to before, the rest may be present as "
                f"well, in a form that is not recognised."
                if present
                else ""
            )
        )

    if all(
        r.status is not ResolutionStatus.RESOLVED
        for r in resolutions
    ):

        print("Nothing to do.")

        return False

    extra = {}

    if db.relocation_table and db.relocation_table.get("at_end"):

        # The rebuilt relocation table may be larger than the
        # reference build's
        extra[db.relocation_table["section"]] = relocs.size_bound(
            len(target.image.reloc_slots)
            + len((db.injection or {}).get("relocations") or [])
            + len(db.data_patches),
            rebuilder.image_end()
            + sum(len(s.contents) for s in db.sections),
        )

    layout = plan_layout(
        rebuilder,
        db.sections,
        prefer_recorded=not args.repack,
        minimum_rva=args.min_section_rva,
        extra=extra,
    )

    def resolve_external(description):

        found = target.resolve_address(description, equivalent=True)

        if found is None:

            recorded = description.get("rva")

            if isinstance(recorded, str):
                recorded = int(recorded, 16)

            reason = target.conflicts.get(recorded)

            detail = target.graph_explanation(recorded)

            raise PatchApplyError(
                f"Added code refers to "
                f"{description.get('kind')} at "
                f"{description.get('section')}+"
                f"{description.get('section_offset')} of the "
                f"original binary, which could not be found "
                f"in the target"
                + (f" ({reason})" if reason else "")
                + (f"\n  {detail}" if detail else "")
            )

        return found[0]

    injector = Injector(
        db,
        layout,
        resolve_external,
        rebuilder.image_base,
    )

    operations, relocation_changes = build_resolved_operations(
        db,
        rebuilder,
        injector,
        block_resolutions,
        data_resolutions,
        target,
        resolver,
        table_resolutions,
    )

    for resolution in table_resolutions:

        if resolution.status is ResolutionStatus.RESOLVED:

            print(
                f"Jump table at RVA 0x{resolution.rva:x} (recorded at "
                f"0x{resolution.recorded_rva:x}): "
                + "; ".join(
                    f"entry {e['index']} {e['original']} -> "
                    f"{e['patched']} (to {e['target']})"
                    for e in resolution.details["entries"]
                )
            )

    check_no_overlap(operations)

    if args.dry_run:

        # Proves every fixup target can be found and encoded
        injector.rebase()

        print(
            f"Dry run: {len(operations)} in-place patches and "
            f"{len(injector.log)} fixups can be applied."
        )

        return False

    rebuild_image(
        db,
        rebuilder,
        operations,
        layout,
        injector,
        exact=False,
        relocation_changes=relocation_changes,
    )

    save_image(rebuilder, args.output_binary)

    return True


def note_stale_output(args):
    """
    Nothing was written in this run. A file that is at the output
    path from before is left as it is (it may be anything, the input
    included) and said to be there: a script that only looks whether
    the output exists would take it for this run's result.
    """

    if getattr(args, "dry_run", False):
        return

    try:
        stale = os.path.exists(args.output_binary)
    except (OSError, TypeError, ValueError):
        return

    if stale:

        print(
            f"\nNote: {args.output_binary} exists from before. This "
            f"run did not write or change it; it is not a result of "
            f"this run."
        )


def main():

    parser = argparse.ArgumentParser(
        description=
        f"{PATCH_ENGINE_NAME} {PATCH_ENGINE_VERSION}"
    )

    parser.add_argument(
        "patch_json",
        help="Patch JSON file",
    )

    parser.add_argument(
        "input_binary",
        help="Input SYS/PE",
    )

    parser.add_argument(
        "output_binary",
        help="Output SYS/PE",
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Check that the patch applies; write nothing",
    )

    parser.add_argument(
        "--force-semantic",
        action="store_true",
        help="Search for every patch location even when the "
             "target is the original binary",
    )

    parser.add_argument(
        "--repack",
        action="store_true",
        help="Semantic mode: place the added sections at the "
             "first free RVA instead of the recorded one",
    )

    parser.add_argument(
        "--min-section-rva",
        type=lambda value: int(value, 0),
        default=0,
        metavar="RVA",
        help="Semantic mode: place the added sections at or "
             "after this RVA",
    )

    parser.add_argument(
        "--min-confidence",
        type=float,
        default=MIN_CONFIDENCE,
        help=f"Reject locations below this confidence "
             f"(default {MIN_CONFIDENCE})",
    )

    parser.add_argument(
        "--ambiguity-margin",
        type=float,
        default=AMBIGUITY_MARGIN,
        help=f"Reject a location whose runner-up is closer than "
             f"this (default {AMBIGUITY_MARGIN})",
    )

    parser.add_argument(
        "--report",
        metavar="FILE",
        help="Semantic mode: write the resolution report as JSON",
    )

    parser.add_argument(
        "--skip-absent",
        action="store_true",
        help=(
            "Semantic mode: leave out an instruction patch when this "
            "build has the code around its place but not the "
            "instructions it replaces, instead of refusing"
        ),
    )

    parser.add_argument(
        "--min-match",
        type=float,
        default=MIN_FUNCTION_MATCH,
        metavar="SHARE",
        help=(
            "Semantic mode: refuse a target in which less than this "
            "share of the original's functions is found "
            f"(default {MIN_FUNCTION_MATCH})"
        ),
    )

    parser.add_argument(
        "--report-limit",
        type=int,
        default=25,
        help="Maximum patches listed in the text report",
    )

    parser.add_argument(
        "--verbose",
        action="store_true",
        help="List every patch location, not only rejected ones",
    )

    parser.add_argument(
        "--debug",
        action="store_true",
        help="Show a traceback on errors",
    )

    args = parser.parse_args()

    try:

        db = PatchLoader().load(
            args.patch_json
        )

        try:

            image = read_binary(
                args.input_binary
            )

        except OSError as e:

            raise PatchLoadError(
                f"Cannot read {args.input_binary}: {e}"
            ) from e

        rebuilder = PERebuilder(
            image
        )

        incomplete = rebuilder.incomplete()

        if incomplete:

            raise PatchLoadError(
                f"{args.input_binary} is not a whole PE file "
                f"(cut off or damaged): "
                + "; ".join(incomplete[:4])
                + (
                    f"; and {len(incomplete) - 4} more"
                    if len(incomplete) > 4
                    else ""
                )
                + ". Nothing was written."
            )

        print(
            ReportGenerator.patch_summary(db)
        )

        print()

        digest = hashlib.sha256(image).hexdigest()

        validator = PatchValidator(
            min_confidence=args.min_confidence,
            ambiguity_margin=args.ambiguity_margin,
        )

        if digest == db.patched_sha256:

            print(
                "Target is already the patched binary. "
                "Nothing to do."
            )

            return EXIT_SUCCESS

        if (
            digest == db.original_sha256
            and not args.force_semantic
        ):

            written = run_exact(
                db,
                rebuilder,
                args,
                validator,
            )

        else:

            written = run_semantic(
                db,
                rebuilder,
                args,
                validator,
            )

        if written:

            print(
                f"\nPatched file written:"
                f"\n{args.output_binary}"
            )

        else:

            note_stale_output(args)

        return EXIT_SUCCESS

    except PatchLoadError as e:

        print(
            f"\nLoad Error: {e}"
        )

        code = EXIT_LOAD_ERROR

    except PatchValidationError as e:

        print(
            f"\nValidation Error: {e}"
        )

        code = EXIT_VALIDATION_ERROR

    except PatchError as e:

        print(
            f"\nPatch Error: {e}"
        )

        code = EXIT_APPLY_ERROR

    except Exception as e:

        print(
            f"\nInternal Error: {type(e).__name__}: {e}"
        )

        code = EXIT_INTERNAL_ERROR

        if not args.debug:
            print("Run again with --debug for a traceback.")

    if args.debug:
        traceback.print_exc()

    note_stale_output(args)

    return code


if __name__ == "__main__":

    sys.exit(
        main()
    )
