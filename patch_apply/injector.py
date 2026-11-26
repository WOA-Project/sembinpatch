# injector.py
#
# Placement and rebasing of the sections a patch adds (PA-12 to PA-16),
# re-encoding of the patched branches that jump into them (PA-08), and
# registration of their unwind entries.

from __future__ import annotations

import struct

import arm64

from exceptions import (
    PatchApplyError,
    SectionInjectionError,
)

from patchmodel import (
    InstructionPatch,
    PatchDatabase,
    SectionAdd,
)

from pe_rebuilder import (
    DIRECTORY_EXCEPTION,
    PERebuilder,
)

from utils import (
    align_up,
)


def plan_layout(
    rebuilder: PERebuilder,
    sections: list[SectionAdd],
    prefer_recorded: bool = True,
    minimum_rva: int = 0,
    extra: dict[str, int] | None = None,
) -> dict[str, int]:
    """
    PA-12. Choose an RVA for every added section.

    Sections go after the last existing one, in patch order. The RVA
    recorded in the patch is kept when it is still free, which makes
    the result identical to the reference build on the original
    binary; otherwise the next aligned RVA is used.
    """

    alignment = rebuilder.section_alignment

    next_rva = max(
        rebuilder.image_end(),
        align_up(minimum_rva, alignment),
    )

    layout = {}

    for section in sections:

        rva = next_rva

        if (
            prefer_recorded
            and section.virtual_address is not None
            and section.virtual_address >= next_rva
            and section.virtual_address % alignment == 0
        ):
            rva = section.virtual_address

        layout[section.name] = rva

        next_rva = align_up(
            rva + max(
                section.virtual_size,
                len(section.contents),
                1,
            ) + (extra or {}).get(section.name, 0),
            alignment,
        )

    return layout


class Injector:
    """
    Rewrites the address-dependent instructions of the added sections
    for their new position and for the target binary's own layout.

    resolve_external(description) -> RVA of an address of the original
    image in the target; it must raise PatchApplyError when it cannot
    be found.
    """

    def __init__(
        self,
        db: PatchDatabase,
        layout: dict[str, int],
        resolve_external,
        image_base: int = 0,
    ):
        self.db = db
        self.layout = layout
        self.resolve_external = resolve_external
        self.image_base = image_base

        # RVAs of the absolute pointers inside the added sections
        self.relocation_slots = []

        self.injection = db.injection or {}

        self.recorded = {
            section.name: section.virtual_address
            for section in db.sections
        }

        # What was rewritten, for the report
        self.log = []

    @property
    def moved(self) -> bool:

        return any(
            self.layout[name] != self.recorded[name]
            for name in self.layout
        )

    def _target_rva(self, target: dict) -> int:

        if target.get("internal"):

            section = target["section"]

            if section not in self.layout:
                raise SectionInjectionError(
                    f"Fixup refers to unknown added "
                    f"section {section}"
                )

            return (
                self.layout[section]
                + int(target["section_offset"], 16)
            )

        return self.resolve_external(target)

    def rebase(self) -> dict[str, bytes]:
        """
        PA-13 to PA-16. Returns the final contents of each added
        section.
        """

        contents = {
            section.name: bytearray(section.contents)
            for section in self.db.sections
        }

        injection = self.injection

        #
        # Absolute pointers of the added sections
        #

        self.relocation_slots = []

        for relocation in injection.get("relocations") or []:

            if relocation.get("type") != "dir64":

                raise SectionInjectionError(
                    f"Added sections use relocation type "
                    f"{relocation.get('type')}, which is not supported"
                )

            section = relocation["section"]

            offset = int(relocation["section_offset"], 16)

            target = self._target_rva(relocation["target"])

            contents[section][offset:offset + 8] = struct.pack(
                "<Q",
                self.image_base + target,
            )

            self.relocation_slots.append(
                self.layout[section] + offset
            )

            self.log.append((section, offset, "dir64", target))

        if injection.get("unpaired_adrp") and self.moved:

            raise SectionInjectionError(
                "Added code has ADRP instructions whose use was "
                "not recognized; it cannot be moved safely"
            )

        def read(section, offset):
            return arm64.word(contents[section][offset:offset + 4])

        def write(section, offset, value):
            contents[section][offset:offset + 4] = arm64.pack(value)

        def check(fixup, section, offset):

            if contents[section][offset:offset + 4].hex() != fixup["bytes"]:
                raise SectionInjectionError(
                    f"{section}+0x{offset:x}: section contents do "
                    f"not match the fixup table"
                )

        #
        # Offsets that some branch lands on: an instruction pair must
        # not be created across one of them.
        #

        landing = {
            (f["target"]["section"], int(f["target"]["section_offset"], 16))
            for f in injection.get("branch_fixups", [])
            if f["target"].get("internal")
        }

        #
        # PA-15: branch fixups
        #

        for fixup in injection.get("branch_fixups", []):

            section = fixup["section"]

            offset = int(fixup["section_offset"], 16)

            check(fixup, section, offset)

            pc = self.layout[section] + offset

            target = self._target_rva(fixup["target"])

            write(
                section,
                offset,
                arm64.retarget(read(section, offset), pc, target),
            )

            self.log.append((section, offset, fixup["type"], target))

        #
        # PA-14, PA-16: data fixups
        #

        adrp_groups = {}

        for fixup in injection.get("data_fixups", []):

            section = fixup["section"]

            offset = int(fixup["section_offset"], 16)

            check(fixup, section, offset)

            pc = self.layout[section] + offset

            target = self._target_rva(fixup["target"])

            kind = fixup["type"]

            if kind in ("adrp_mem", "adrp_add"):

                adrp_offset = int(fixup["adrp_section_offset"], 16)

                adrp_groups.setdefault(
                    (section, adrp_offset),
                    [],
                ).append((offset, target))

                continue

            w = read(section, offset)

            try:

                write(section, offset, arm64.retarget(w, pc, target))

            except arm64.RelocationRangeError:

                #
                # ADR reaches +-1 MB. The injected code keeps a NOP in
                # front of each ADR so that the pair can become
                # ADRP + ADD.
                #

                if (
                    kind != "adr"
                    or offset < 4
                    or read(section, offset - 4) != arm64.NOP
                    or (section, offset) in landing
                ):
                    raise

                adrp, add = arm64.adr_to_adrp_add(w, pc, target)

                write(section, offset - 4, adrp)

                write(section, offset, add)

                kind = "adr->adrp+add"

            self.log.append((section, offset, kind, target))

        for (section, adrp_offset), uses in adrp_groups.items():

            pages = {target & ~0xFFF for _offset, target in uses}

            if len(pages) != 1:

                raise SectionInjectionError(
                    f"{section}+0x{adrp_offset:x}: the addresses "
                    f"sharing this ADRP no longer lie on one page"
                )

            pc = self.layout[section] + adrp_offset

            write(
                section,
                adrp_offset,
                arm64.retarget(
                    read(section, adrp_offset),
                    pc,
                    pages.pop(),
                ),
            )

            for offset, target in uses:

                write(
                    section,
                    offset,
                    arm64.set_low12(read(section, offset), target),
                )

                self.log.append((section, offset, "adrp+lo12", target))

        return {
            name: bytes(data)
            for name, data in contents.items()
        }

    def retarget_patched(
        self,
        patch: InstructionPatch,
        new_rva: int,
        block: dict,
    ) -> bytes:
        """
        PA-08. The patched bytes of one instruction, valid at new_rva.

        A branch into an added section is pointed at that section's
        new address. A branch that stays inside the patched function
        keeps its displacement, because the block moved together with
        the function.
        """

        if len(patch.patched) != 4:
            return patch.patched

        w = arm64.word(patch.patched)

        reference = patch.entry.get("patched_reference")

        if reference is None:

            if not arm64.is_pc_relative(w):
                return patch.patched

            if patch.patch_target_section in self.layout:

                target = (
                    self.layout[patch.patch_target_section]
                    + patch.patch_target_offset
                )

                return arm64.pack(arm64.retarget(w, new_rva, target))

            raise PatchApplyError(
                f"Patched instruction at RVA 0x{patch.rva:x} depends "
                f"on its address but the patch file does not say "
                f"what it refers to; regenerate it with patchgen"
            )

        #
        # Point the instruction at the same thing in this build
        #

        target = self._target_rva(reference["target"])

        kind = reference["kind"]

        try:

            if kind in ("branch", "adr", "literal"):
                w = arm64.retarget(w, new_rva, target)

            elif kind == "adrp":
                w = arm64.retarget(w, new_rva, target & ~0xFFF)

            elif reference.get("lo12"):
                w = arm64.set_low12(w, target)

            elif target & 0xFFF != int(
                reference["target"]["rva"], 16
            ) & 0xFFF:

                raise PatchApplyError(
                    f"Patched instruction at RVA 0x{patch.rva:x} uses "
                    f"a page address that is no longer page aligned "
                    f"in this build"
                )

        except arm64.RelocationRangeError as e:

            raise PatchApplyError(
                f"Patched instruction at RVA 0x{patch.rva:x}: {e}"
            ) from e

        self.log.append((block["section"], new_rva, "patched_" + kind, target))

        return arm64.pack(w)


def is_pdata_append(
    db: PatchDatabase,
    patch,
) -> bool:
    """
    True for the data patch that only appends the unwind entries of
    the added sections to the exception table. On another build those
    entries are regenerated instead (append_pdata).
    """

    additions = (db.injection or {}).get("pdata_additions") or []

    if not additions or patch.section_offset is None:
        return False

    recorded_size = next(
        (
            d.size
            for d in db.data_directories
            if d.index == DIRECTORY_EXCEPTION
        ),
        None,
    )

    if recorded_size is None:
        return False

    table_end = recorded_size - 8 * len(additions)

    return (
        patch.section_offset >= table_end
        and patch.section_offset + len(patch.original) <= recorded_size
        and not any(patch.original)
    )


def append_pdata(
    rebuilder: PERebuilder,
    db: PatchDatabase,
    layout: dict[str, int],
    contents: dict[str, bytes],
) -> int:
    """
    Add the unwind entries of the injected functions to the target's
    exception table and grow the table. Returns the number added.

    Must run before the added sections are written: when the table
    cannot grow where it is, it is appended to contents[last section].
    """

    additions = (db.injection or {}).get("pdata_additions") or []

    if not additions:
        return 0

    table_rva, table_size = rebuilder.get_data_directory(
        DIRECTORY_EXCEPTION
    )

    if not table_rva:
        raise SectionInjectionError(
            "Target has no exception table to extend"
        )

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

    if section is None:
        raise SectionInjectionError(
            "Exception table is not inside a section"
        )

    needed = 8 * len(additions)

    end_rva = table_rva + table_size

    end_offset = rebuilder.rva_to_offset(table_rva) + table_size

    # Room after the table, inside its section, that is still empty
    in_place = (
        end_rva + needed <= section.virtual_address + section.raw_size
        and not any(rebuilder.image[end_offset:end_offset + needed])
    )

    entries = []

    for addition in additions:

        begin = (
            layout[addition["section"]]
            + int(addition["section_offset"], 16)
        )

        unwind = int(addition["unwind_data"], 16)

        if addition["flag"] == 0:

            xdata = addition.get("xdata") or {}

            if not xdata.get("internal"):
                raise SectionInjectionError(
                    "Unwind record of an added function lies "
                    "outside the added sections"
                )

            unwind = (
                layout[xdata["section"]]
                + int(xdata["section_offset"], 16)
            )

        entries.append((begin, unwind))

    entries.sort()

    if table_size >= 8:

        last_begin = struct.unpack_from(
            "<I",
            rebuilder.image,
            end_offset - 8,
        )[0]

        if entries[0][0] <= last_begin:
            raise SectionInjectionError(
                "Added functions do not sort after the existing "
                "exception table entries"
            )

    packed = b"".join(
        struct.pack("<II", begin, unwind)
        for begin, unwind in entries
    )

    if in_place:

        rebuilder.image[end_offset:end_offset + needed] = packed

        rebuilder.set_data_directory_size(
            DIRECTORY_EXCEPTION,
            table_size + needed,
        )

        rebuilder.grow_section_virtual_size(
            section.name,
            (table_rva - section.virtual_address) + table_size + needed,
        )

    else:

        #
        # No room: the whole table moves to the end of the last added
        # section. Its entries hold RVAs, so it can live anywhere.
        #

        start = rebuilder.rva_to_offset(table_rva)

        table = bytes(rebuilder.image[start:start + table_size]) + packed

        host = db.sections[-1].name

        data = contents[host]

        offset = len(data) + (-len(data) % 8)

        contents[host] = data + bytes(offset - len(data)) + table

        rebuilder.set_data_directory(
            DIRECTORY_EXCEPTION,
            layout[host] + offset,
            len(table),
        )

    return len(additions)
