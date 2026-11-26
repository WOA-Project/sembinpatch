# verify_output.py
#
# Independent check of a patched image: decodes every address-dependent
# instruction of the added sections, and every patched branch into
# them, straight from the output file and compares where it points
# with where the patch says it must point.
#
# It also checks the tables the loader depends on: the base relocation
# table (every slot inside the file and holding an address of the
# image, every absolute pointer of the added sections relocated) and
# the exception directory (inside a section, sorted).
#
# It shares only the instruction decoder (arm64.py) with the applier.
#
# Usage: verify_output.py <patched.sys> <patch.json> [--report FILE]
#
# Without a report every patch is expected at its recorded RVA, which
# is right when the target is the build the patch was made from. With
# the report of "patch_apply.py --report" every patch is checked where
# it was resolved to, so outputs made from other builds can be checked
# too.

from __future__ import annotations

import json
import struct

import arm64


def read_sections(data):

    pe = struct.unpack_from("<I", data, 0x3C)[0]

    file_header = pe + 4

    count = struct.unpack_from("<H", data, file_header + 2)[0]

    table = (
        file_header
        + 20
        + struct.unpack_from("<H", data, file_header + 16)[0]
    )

    sections = {}

    for i in range(count):

        s = table + i * 40

        name = data[s:s + 8].rstrip(b"\0").decode()

        vsize, va, rsize, raw = struct.unpack_from("<IIII", data, s + 8)

        sections[name] = {
            "virtual_address": va,
            "virtual_size": vsize,
            "raw_offset": raw,
            "raw_size": rsize,
        }

    return sections


def read_characteristics(data):
    """
    {section name: characteristics}
    """

    pe = struct.unpack_from("<I", data, 0x3C)[0]

    file_header = pe + 4

    count = struct.unpack_from("<H", data, file_header + 2)[0]

    table = (
        file_header
        + 20
        + struct.unpack_from("<H", data, file_header + 16)[0]
    )

    return {
        data[s:s + 8].rstrip(b"\0").decode(): struct.unpack_from(
            "<I", data, s + 36
        )[0]
        for s in range(table, table + count * 40, 40)
    }


REL_ABSOLUTE = 0
REL_DIR64 = 10

SCN_CNT_CODE = 0x00000020
SCN_MEM_EXECUTE = 0x20000000


def load_report(report):
    """
    (block resolutions, data resolutions) of a patch_apply.py report,
    given as a path or as the parsed document. Both are in patch
    order.
    """

    if not isinstance(report, dict):

        with open(report, "r", encoding="utf-8") as f:
            report = json.load(f)

    resolutions = report["resolutions"]

    return (
        [r for r in resolutions if r["kind"] == "instruction_block"],
        [r for r in resolutions if r["kind"] == "data"],
    )


def load_table_report(report):
    """
    The jump table resolutions of a patch_apply.py report, in patch
    order.
    """

    if not isinstance(report, dict):

        with open(report, "r", encoding="utf-8") as f:
            report = json.load(f)

    return [
        r for r in report["resolutions"] if r["kind"] == "jump_table"
    ]


def resolved_rva(resolution):
    """
    RVA a patch was applied at, None when it was not applied.
    """

    if resolution["status"] != "resolved":
        return None

    if resolution.get("rva") is None:
        return None

    return int(resolution["rva"], 16)


def read_relocations(data, offset, rva, size):
    """
    ({slot rva: type}, problems) of the base relocation table at the
    given file offset. Padding entries are left out.
    """

    if not rva and not size:
        return ({}, [])

    if offset is None:

        return (
            {},
            [
                f"relocation table {rva:#x}+{size:#x} is not "
                f"inside a section"
            ],
        )

    entries = {}

    problems = []

    position = 0

    while position < size:

        if position + 8 > size:

            problems.append(
                f"relocation table: {size - position} stray bytes "
                f"at its end"
            )

            break

        page, block = struct.unpack_from(
            "<II", data, offset + position
        )

        if block < 8 or block % 4 or position + block > size:

            problems.append(
                f"relocation table: block at +{position:#x} "
                f"(page {page:#x}) has size {block:#x}"
            )

            break

        if page % 0x1000:

            problems.append(
                f"relocation table: block at +{position:#x} is for "
                f"{page:#x}, not a page"
            )

        for i in range(position + 8, position + block, 2):

            value = struct.unpack_from("<H", data, offset + i)[0]

            kind = value >> 12

            if kind == REL_ABSOLUTE:
                continue

            slot = page + (value & 0xFFF)

            if slot in entries:

                problems.append(
                    f"relocation table: {slot:#x} is listed twice"
                )

            entries[slot] = kind

        position += block

    return (entries, problems)


def verify_output(
    output_path,
    patch_path,
    external_rva=None,
    block_rva=None,
    report=None,
):
    """
    Returns (checked, problems).

    external_rva(description) -> expected RVA of an address of the
    original image in this output. Defaults to the recorded RVA, which
    is right whenever the target has the original's layout.

    block_rva(block) -> RVA the block was applied at. Defaults to the
    recorded one.

    report: path (or parsed document) of the report patch_apply.py
    wrote for this output. Every patch is then checked at the RVA it
    was resolved to and patches that were not applied are skipped.
    Addresses of the original image that the checker cannot know in
    another build (no external_rva) are only checked to be inside the
    image.
    """

    with open(output_path, "rb") as f:
        data = f.read()

    with open(patch_path, "r", encoding="utf-8") as f:
        root = json.load(f)

    sections = read_sections(data)

    injection = root["injection"]

    problems = []

    checked = 0

    located = report is not None

    characteristics = read_characteristics(data) if located else {}

    added = {s["section"] for s in injection["sections"]}

    def section_of(rva):

        for name, s in sections.items():

            start = s["virtual_address"]

            if start <= rva < start + max(
                s["virtual_size"], s["raw_size"]
            ):
                return name

        return None

    def in_code(rva):

        name = section_of(rva)

        return name is not None and bool(
            characteristics[name] & (SCN_CNT_CODE | SCN_MEM_EXECUTE)
        )

    def file_offset(rva, size=1):
        """
        File offset of [rva, rva + size) when all of it is in the raw
        data of one section.
        """

        for s in sections.values():

            start = s["virtual_address"]

            if (
                start <= rva
                and rva + max(size, 1) <= start + s["raw_size"]
            ):
                return s["raw_offset"] + rva - start

        return None

    def word_at(rva):

        for s in sections.values():

            start = s["virtual_address"]

            if start <= rva < start + s["raw_size"]:

                offset = s["raw_offset"] + rva - start

                return arm64.word(data[offset:offset + 4])

        raise ValueError(f"RVA {rva:#x} is not in the file")

    def expected(target):

        if target.get("internal"):

            return (
                sections[target["section"]]["virtual_address"]
                + int(target["section_offset"], 16)
            )

        if external_rva is not None:
            return external_rva(target)

        if located:
            # Not known in another build
            return None

        return int(target["rva"], 16)

    def site(fixup, field="section_offset"):

        return (
            sections[fixup["section"]]["virtual_address"]
            + int(fixup[field], 16)
        )

    for name in {s["section"] for s in injection["sections"]}:

        if name not in sections:
            problems.append(f"section {name} is missing")

    if problems:
        return (checked, problems)

    #
    # Branches of the added code
    #

    for fixup in injection["branch_fixups"]:

        pc = site(fixup)

        checked += 1

        if located:

            try:
                actual = arm64.branch_target(word_at(pc), pc)

            except ValueError as error:

                problems.append(f"branch at {pc:#x}: {error}")

                continue

            want = expected(fixup["target"])

            if want is None:

                if actual is None or not in_code(actual):

                    problems.append(
                        f"branch at {pc:#x} goes to "
                        f"{'nowhere' if actual is None else hex(actual)}"
                        f", which is not code of the image"
                    )

            elif actual != want:

                problems.append(
                    f"branch at {pc:#x} goes to "
                    f"{'nowhere' if actual is None else hex(actual)}"
                    f", expected {want:#x}"
                )

            continue

        actual = arm64.branch_target(word_at(pc), pc)

        if actual != expected(fixup["target"]):

            problems.append(
                f"branch at {pc:#x} goes to {actual:#x}, "
                f"expected {expected(fixup['target']):#x}"
            )

    #
    # Address computations of the added code
    #

    for fixup in injection["data_fixups"]:

        pc = site(fixup)

        checked += 1

        try:

            w = word_at(pc)

            if fixup["type"] in ("adrp_mem", "adrp_add"):

                adrp_pc = site(fixup, "adrp_section_offset")

                page = arm64.branch_target(word_at(adrp_pc), adrp_pc)

                low = arm64.low12(w)

                actual = None if low is None else page + low

            elif arm64.is_adr(w) or arm64.is_literal_load(w):

                actual = arm64.branch_target(w, pc)

            elif arm64.is_add_immediate(w) and arm64.is_adrp(
                word_at(pc - 4)
            ):

                # ADR that was widened to ADRP + ADD
                actual = (
                    arm64.branch_target(word_at(pc - 4), pc - 4)
                    + arm64.low12(w)
                )

            else:

                actual = None

        except ValueError as error:

            if not located:
                raise

            problems.append(f"address at {pc:#x}: {error}")

            continue

        want = expected(fixup["target"])

        if want is None:

            # Address of the original image in another build
            if actual is None or section_of(actual) is None:

                problems.append(
                    f"address at {pc:#x} is "
                    f"{'undecodable' if actual is None else hex(actual)}"
                    f", which is not inside the image"
                )

        elif actual != want:

            problems.append(
                f"address at {pc:#x} is "
                f"{'undecodable' if actual is None else hex(actual)}, "
                f"expected {want:#x}"
            )

    #
    # Patched branches into the added sections
    #

    block_resolutions, data_resolutions = (
        load_report(report) if located else ([], [])
    )

    block_patches = [
        patch
        for patch in root["patches"]
        if patch["kind"] == "arm64_instruction_block"
    ]

    data_patches = [
        patch
        for patch in root["patches"]
        if patch["kind"] == "data"
    ]

    def report_matches(what, patches, resolutions, recorded):
        """
        The report has to be the one of this patch file.
        """

        if len(patches) != len(resolutions):

            problems.append(
                f"the report lists {len(resolutions)} {what}, the "
                f"patch has {len(patches)}"
            )

            return False

        for index, (patch, resolution) in enumerate(
            zip(patches, resolutions)
        ):

            if resolution.get("recorded_rva") is None:
                continue

            if int(resolution["recorded_rva"], 16) != recorded(patch):

                problems.append(
                    f"the report is not for this patch: entry "
                    f"{index} of its {what} was recorded at "
                    f"{resolution['recorded_rva']}, the patch says "
                    f"{recorded(patch):#x}"
                )

                return False

        return True

    if located:

        checked += 2

        if not report_matches(
            "instruction blocks",
            block_patches,
            block_resolutions,
            lambda patch: int(patch["start_rva"], 16),
        ):
            block_patches = []

        if not report_matches(
            "data patches",
            data_patches,
            data_resolutions,
            lambda patch: int(patch["rva"], 16),
        ):
            data_patches = []

    for patch, resolution in zip(block_patches, block_resolutions):

        start = (
            block_rva(patch)
            if block_rva is not None
            else resolved_rva(resolution)
        )

        if start is None:
            # Not applied
            continue

        for index, ins in enumerate(patch["instructions"]):

            pc = start + 4 * index

            where = f"{pc:#x} (recorded at {ins['rva']})"

            checked += 1

            try:
                w = word_at(pc)

            except ValueError as error:

                problems.append(f"instruction at {where}: {error}")

                continue

            recorded = arm64.word(bytes.fromhex(ins["patched_bytes"]))

            reference = ins.get("patched_reference")

            section = ins.get("patch_target_section")

            if ins.get("moved_from") is not None:

                # This build's own copy of an original instruction:
                # nothing to compare it with
                continue

            if section in added:

                want = (
                    sections[section]["virtual_address"]
                    + int(ins["patch_target_offset"], 16)
                )

                kind = "branch"

            elif reference is not None:

                want = expected(reference["target"])

                kind = reference.get("kind")

            elif section is not None and arm64.is_pc_relative(recorded):

                want = None

                kind = "branch"

            else:

                # Does not depend on its address
                if arm64.pack(w).hex() != ins["patched_bytes"]:

                    if located and resolution.get("registers"):

                        #
                        # This build keeps the value in another
                        # register: the patched instruction with
                        # exactly the renaming the report states
                        #

                        try:

                            renaming = arm64.register_renaming(recorded, w)

                        except ValueError as error:

                            problems.append(
                                f"instruction at {where} is "
                                f"{arm64.pack(w).hex()}, which is not "
                                f"the patched {ins['patched_bytes']} "
                                f"with other registers: {error}"
                            )

                            continue

                        stated = {
                            f"x{old}": f"x{new}"
                            for old, new in sorted(renaming.items())
                            if old != new
                        }

                        if (
                            stated != resolution["registers"]
                            or resolution.get("written")
                            != arm64.pack(w).hex()
                        ):

                            problems.append(
                                f"instruction at {where} is "
                                f"{arm64.pack(w).hex()}: the patched "
                                f"{ins['patched_bytes']} with "
                                f"{stated}, the report says "
                                f"{resolution['registers']} and "
                                f"{resolution.get('written')}"
                            )

                        continue

                    problems.append(
                        f"instruction at {where} is "
                        f"{arm64.pack(w).hex()}, not the patched "
                        f"{ins['patched_bytes']}"
                    )

                continue

            if reference is not None and reference.get("lo12"):

                #
                # The low 12 bits of an address whose page an ADRP
                # before it forms
                #

                if want is not None:

                    try:
                        same = arm64.set_low12(recorded, want & 0xFFF) == w

                    except Exception:
                        same = False

                    if not same:

                        problems.append(
                            f"instruction at {where} is "
                            f"{arm64.pack(w).hex()}, not the patched "
                            f"{ins['patched_bytes']} with the low 12 "
                            f"bits of {want:#x}"
                        )

                continue

            actual = arm64.branch_target(w, pc)

            if want is not None:

                if actual != want:

                    problems.append(
                        f"hook at {where} goes to "
                        f"{'nowhere' if actual is None else hex(actual)}"
                        f", expected {want:#x}"
                    )

                    continue

            elif kind == "branch":

                if actual is None or not in_code(actual):

                    problems.append(
                        f"branch at {where} goes to "
                        f"{'nowhere' if actual is None else hex(actual)}"
                        f", which is not code of the image"
                    )

                    continue

            else:

                # Some other address of the original image
                continue

            # Apart from where it goes it must be the recorded
            # instruction
            try:
                same = arm64.retarget(recorded, pc, actual) == w

            except Exception:
                same = False

            if not same:

                problems.append(
                    f"instruction at {where} is {arm64.pack(w).hex()}"
                    f", not a relocated {ins['patched_bytes']} "
                    f"({ins.get('patched')})"
                )

    for patch in [] if located else root["patches"]:

        if patch["kind"] != "arm64_instruction_block":
            continue

        start = (
            block_rva(patch)
            if block_rva is not None
            else int(patch["start_rva"], 16)
        )

        for index, ins in enumerate(patch["instructions"]):

            pc = start + 4 * index

            w = word_at(pc)

            checked += 1

            if ins["patch_target_section"] in {
                s["section"] for s in injection["sections"]
            }:

                want = (
                    sections[ins["patch_target_section"]][
                        "virtual_address"
                    ]
                    + int(ins["patch_target_offset"], 16)
                )

                actual = arm64.branch_target(w, pc)

                if actual != want:

                    problems.append(
                        f"hook at {pc:#x} goes to "
                        f"{'nowhere' if actual is None else hex(actual)}"
                        f", expected {want:#x}"
                    )

            elif pc == int(ins["rva"], 16):

                if arm64.pack(w).hex() != ins["patched_bytes"]:

                    problems.append(
                        f"instruction at {pc:#x} is not the "
                        f"patched one"
                    )

    #
    # Unwind entries of the added functions
    #

    pe = struct.unpack_from("<I", data, 0x3C)[0]

    directories = pe + 4 + 20 + 0x70

    table_rva, table_size = struct.unpack_from(
        "<II", data, directories + 3 * 8
    )

    begins = set()

    table_offset = file_offset(table_rva, table_size)

    if table_rva or table_size:

        checked += 1

        if table_offset is None:

            problems.append(
                f"exception directory {table_rva:#x}+{table_size:#x} "
                f"is not inside a section"
            )

        elif table_size % 8:

            problems.append(
                f"exception directory size {table_size:#x} is not a "
                f"whole number of entries"
            )

    if table_offset is not None:

        ordered = [
            struct.unpack_from("<I", data, table_offset + i * 8)[0]
            for i in range(table_size // 8)
        ]

        begins = set(ordered)

        checked += 1

        for index, (first, second) in enumerate(
            zip(ordered, ordered[1:])
        ):

            if second <= first:

                problems.append(
                    f"exception directory is not sorted: entry "
                    f"{index + 1} begins at {second:#x}, after "
                    f"{first:#x}"
                )

                break

    for addition in injection["pdata_additions"]:

        want = (
            sections[addition["section"]]["virtual_address"]
            + int(addition["section_offset"], 16)
        )

        checked += 1

        if want not in begins:

            problems.append(
                f"no unwind entry for the added function "
                f"at {want:#x}"
            )

    #
    # Base relocations
    #

    optional = pe + 4 + 20

    image_base = struct.unpack_from("<Q", data, optional + 0x18)[0]

    size_of_image = struct.unpack_from("<I", data, optional + 0x38)[0]

    reloc_rva, reloc_size = struct.unpack_from(
        "<II", data, directories + 5 * 8
    )

    relocated, reloc_problems = read_relocations(
        data,
        file_offset(reloc_rva, reloc_size),
        reloc_rva,
        reloc_size,
    )

    checked += 1

    problems.extend(reloc_problems)

    for rva, kind in sorted(relocated.items()):

        checked += 1

        if kind != REL_DIR64:

            problems.append(
                f"relocation at {rva:#x} has type {kind}, "
                f"expected DIR64"
            )

            continue

        offset = file_offset(rva, 8)

        if offset is None:

            problems.append(
                f"relocated slot {rva:#x} is not inside the raw "
                f"data of a section"
            )

            continue

        value = struct.unpack_from("<Q", data, offset)[0]

        if not image_base <= value < image_base + size_of_image:

            problems.append(
                f"relocated slot {rva:#x} holds {value:#x}, which "
                f"is not an address of the image"
            )

    #
    # Absolute pointers of the added sections
    #

    #
    # Entries of jump tables: each holds the value written for it,
    # and leads where the entries it was to join lead
    #

    table_patches = [
        patch
        for patch in root["patches"]
        if patch["kind"] == "arm64_jump_table"
    ]

    if located:

        table_resolutions = load_table_report(report)

        if len(table_resolutions) != len(table_patches):

            problems.append(
                f"the report lists {len(table_resolutions)} jump "
                f"tables, the patch has {len(table_patches)}"
            )

            table_patches = []

    else:

        table_resolutions = [None] * len(table_patches)

    for patch, resolution in zip(table_patches, table_resolutions):

        size = patch["entry_size"]

        if resolution is None:

            table_rva = int(patch["rva"], 16)

            entries = [
                (e, int(e["rva"], 16), e["patched"])
                for e in patch["entries"]
            ]

        else:

            table_rva = resolved_rva(resolution)

            if table_rva is None:
                # Not applied
                continue

            written = {e["index"]: e for e in resolution["entries"]}

            checked += 1

            if sorted(written) != sorted(
                e["index"] for e in patch["entries"]
            ):

                problems.append(
                    f"jump table at {table_rva:#x}: the report lists "
                    f"entries {sorted(written)}, the patch changes "
                    f"{sorted(e['index'] for e in patch['entries'])}"
                )

                continue

            entries = [
                (
                    e,
                    int(written[e["index"]]["rva"], 16),
                    written[e["index"]]["patched"],
                )
                for e in patch["entries"]
            ]

        for entry, rva, patched in entries:

            checked += 1

            where = f"{rva:#x} (recorded at {entry['rva']})"

            if rva != table_rva + entry["index"] * size:

                problems.append(
                    f"jump table entry at {where} is not entry "
                    f"{entry['index']} of the table at {table_rva:#x}"
                )

                continue

            offset = file_offset(rva, size)

            if offset is None:

                problems.append(
                    f"jump table entry at {where} is not in the file"
                )

                continue

            actual = data[offset:offset + size].hex()

            if actual != patched:

                problems.append(
                    f"jump table entry at {where} is {actual}, not "
                    f"the patched {patched}"
                )

                continue

            unchanged = [
                j
                for j in entry["same_as"]
                if j not in {e["index"] for e in patch["entries"]}
            ]

            if unchanged:

                other = file_offset(table_rva + unchanged[0] * size, size)

                if (
                    other is None
                    or data[other:other + size].hex() != actual
                ):

                    problems.append(
                        f"jump table entry at {where} does not lead "
                        f"where entry {unchanged[0]} leads"
                    )

    #
    # Data patches, where the report says they were applied
    #

    for patch, resolution in zip(data_patches, data_resolutions):

        rva = resolved_rva(resolution)

        if rva is None:
            # Not applied
            continue

        checked += 1

        where = f"{rva:#x} (recorded at {patch['rva']})"

        patched = bytes.fromhex(patch["patched"])

        pointer = patch.get("pointer")

        size = 8 if pointer and pointer.get("patched") else len(patched)

        offset = file_offset(rva, size)

        if offset is None:

            problems.append(
                f"data patch at {where}: {size} bytes at RVA "
                f"{rva:#x} are not in the file"
            )

            continue

        actual = data[offset:offset + size]

        if not pointer:

            if actual != patched:

                problems.append(
                    f"data at {where} is {actual.hex()}, not the "
                    f"patched {patched.hex()}"
                )

            continue

        target = pointer.get("patched")

        if not target:

            # No longer a pointer: plain bytes
            if any(rva - 8 < slot < rva + size for slot in relocated):

                problems.append(
                    f"data at {where} is not a pointer any more but "
                    f"is still in the relocation table"
                )

            if actual != patched:

                problems.append(
                    f"data at {where} is {actual.hex()}, not the "
                    f"patched {patched.hex()}"
                )

            continue

        value = struct.unpack("<Q", actual)[0]

        if relocated.get(rva) != REL_DIR64:

            problems.append(
                f"pointer at {where} is not in the relocation table"
            )

        want = expected(target)

        if want is not None:

            if value != image_base + want:

                problems.append(
                    f"pointer at {where} is {value:#x}, expected "
                    f"{image_base + want:#x} "
                    f"({target['section']}+{target['section_offset']})"
                )

        elif section_of(value - image_base) is None:

            problems.append(
                f"pointer at {where} is {value:#x}, which is not "
                f"inside the image"
            )

    for relocation in injection.get("relocations") or []:

        slot = site(relocation)

        checked += 1

        if relocated.get(slot) != REL_DIR64:

            problems.append(
                f"pointer at {slot:#x} "
                f"({relocation['section']}+"
                f"{relocation['section_offset']}) is not in the "
                f"relocation table"
            )

            continue

        offset = file_offset(slot, 8)

        if offset is None:
            # Reported above
            continue

        value = struct.unpack_from("<Q", data, offset)[0]

        want = expected(relocation["target"])

        if want is None:

            # Address of the original image in another build
            if section_of(value - image_base) is None:

                problems.append(
                    f"pointer at {slot:#x} is {value:#x}, which is "
                    f"not inside the image"
                )

            continue

        want = image_base + want

        if value != want:

            problems.append(
                f"pointer at {slot:#x} is {value:#x}, "
                f"expected {want:#x}"
            )

    #
    # Header consistency
    #

    alignment = struct.unpack_from("<I", data, optional + 0x20)[0]

    end = max(
        s["virtual_address"] + max(s["virtual_size"], 1)
        for s in sections.values()
    )

    end = (end + alignment - 1) // alignment * alignment

    checked += 1

    if size_of_image != end:

        problems.append(
            f"SizeOfImage is {size_of_image:#x}, "
            f"sections end at {end:#x}"
        )

    return (checked, problems)


if __name__ == "__main__":

    import sys

    arguments = sys.argv[1:]

    report_path = None

    if "--report" in arguments:

        position = arguments.index("--report")

        if position + 1 >= len(arguments):
            sys.exit("--report needs a file")

        report_path = arguments[position + 1]

        del arguments[position:position + 2]

    if len(arguments) == 3 and report_path is None:
        report_path = arguments.pop()

    if len(arguments) != 2:

        sys.exit(
            "usage: verify_output.py <patched.sys> <patch.json> "
            "[--report FILE | FILE]"
        )

    count, found = verify_output(
        arguments[0],
        arguments[1],
        report=report_path,
    )

    if report_path is not None:

        skipped = [
            r
            for group in load_report(report_path)
            for r in group
            if resolved_rva(r) is None
        ]

        if skipped:

            print(
                f"{len(skipped)} patches were not applied and are "
                f"not checked"
            )

    print(f"{count} checks, {len(found)} problems")

    for problem in found[:40]:
        print(" ", problem)

    sys.exit(1 if found else 0)
