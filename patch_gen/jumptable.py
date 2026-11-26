# jumptable.py
#
# Jump tables of switch statements, as the Microsoft compiler emits
# them for ARM64: a table of entries among the code, each the distance
# from a base address to the code of one case, in instructions.
#
#     [sub  wI, wJ, #bias]           optional: the lowest case
#     cmp   wI, #N                   N + 1 entries
#     b.hi  default
#     [cmp  wI, #N                   optional: the index clamped against
#      csel wI, wI, wzr, ls          speculation (/Qspectre)
#      csdb]
#     adr   xB, table
#     ldrsb xT, [xB, wI, uxtw]       or ldrb / ldrh / ldrsh / ldr / ldrsw
#     [adr  xC, base]                optional: the base, when not the table
#                                    (xC may be xB again)
#     add   xT, xB, xT, lsl #2       (or the base register xC)
#     br    xT
#
# The bytes of such a table are not instructions and not constants: a
# changed entry means "this case now goes there". In another build the
# same switch has other distances in every entry, so an entry cannot be
# found by its value; patchgen records which entries a patch changes
# and where they then lead, and patch_apply makes the same change in
# the table of the build being patched.
#
# In code compiled without optimisation the index lives in a stack
# slot and is loaded again after the bound was checked:
#
#     [sub  wC, wC, #bias]
#     str   wC, [sp, #slot]
#     ldr   wC, [sp, #slot]
#     cmp   wC, #N
#     b.hi  default
#     ldr   wI, [sp, #slot]
#     adr   xB, table ...
#
# Only these forms are recognised. Anything else is left alone: a
# table that is not recognised is never guessed at.

from __future__ import annotations


def _sign_extend(value, bits):

    if value & (1 << (bits - 1)):
        value -= 1 << bits

    return value


def _adr_target(w, pc):
    """
    Target of ADR at pc, None for any other instruction.
    """

    if (w & 0x9F000000) != 0x10000000:
        return None

    imm = _sign_extend((((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3), 21)

    return pc + imm


def _load(w):
    """
    A load with a register index: (rt, rn, rm, entry size, signed to 64
    bits, signed to 32 bits), None for anything else or a form that does
    not index a table of entries of its own size.
    """

    # size 111 V=0 00 opc 1 Rm option S 10 Rn Rt
    if (w & 0x3F200C00) != 0x38200800:
        return None

    size = w >> 30

    if size > 2:
        return None

    opc = (w >> 22) & 3

    if opc == 0:
        # A store
        return None

    option = (w >> 13) & 7

    if option not in (2, 3):
        # Index neither a zero-extended W register nor an X register
        return None

    scaled = (w >> 12) & 1

    if size and not scaled:
        return None

    if size == 2 and opc == 3:
        return None

    return (
        w & 0x1F,
        (w >> 5) & 0x1F,
        (w >> 16) & 0x1F,
        1 << size,
        opc == 2,
        opc == 3,
    )


def _add(w):
    """
    add xD, xN, xM, lsl #2 or add xD, xN, wM, <extend> #2:
    (rd, rn, rm, None or (extended bits, signed)).
    """

    # Shifted register, 64 bit, LSL
    if (w & 0xFFE00000) == 0x8B000000:

        if (w >> 10) & 0x3F != 2:
            return None

        return (w & 0x1F, (w >> 5) & 0x1F, (w >> 16) & 0x1F, None)

    # Extended register, 64 bit
    if (w & 0xFFE00000) == 0x8B200000:

        if (w >> 10) & 7 != 2:
            return None

        option = (w >> 13) & 7

        bits = (8, 16, 32, 64)[option & 3]

        return (
            w & 0x1F,
            (w >> 5) & 0x1F,
            (w >> 16) & 0x1F,
            (bits, bool(option & 4)),
        )

    return None


def parse_dispatch(word_at, read, br_rva):
    """
    The jump table whose dispatch ends with the BR at br_rva, or None.

    word_at(rva) -> instruction word or None
    read(rva, size) -> bytes or None

    Result:
        dispatch_rva   first instruction of the dispatch (the ADR)
        length         its instructions (4 or 5)
        bound_rva      the CMP
        table_rva, base_rva, entry_size, signed, count, bias
        default_rva    where the B.HI goes
        values         the entries, as stored
        targets        where each leads
    """

    w = word_at(br_rva)

    if w is None or (w & 0xFFFFFC1F) != 0xD61F0000:
        return None

    jump_register = (w >> 5) & 0x1F

    add = _add(word_at(br_rva - 4) or 0)

    if add is None or add[0] != jump_register:
        return None

    _rd, base_register, value_register, extension = add

    position = br_rva - 8

    base_rva = None

    table_register = base_register

    w = word_at(position)

    if w is None:
        return None

    if _load(w) is None:

        # A base of its own
        base_rva = _adr_target(w, position)

        if base_rva is None or w & 0x1F != base_register:
            return None

        position -= 4

        table_register = None

        w = word_at(position)

        if w is None:
            return None

    load = _load(w)

    if load is None:
        return None

    rt, rn, index_register, entry_size, signed64, signed32 = load

    if rt != value_register:
        return None

    if table_register is not None and rn != table_register:
        return None

    if value_register == base_register:
        # The base would be the loaded value itself
        return None

    if extension is None:

        # The loaded value as it is in the X register
        if signed32:
            return None

        signed = signed64

    else:

        bits, signed = extension

        if bits != 8 * entry_size:
            return None

    position -= 4

    w = word_at(position)

    table_rva = _adr_target(w or 0, position)

    if table_rva is None or w & 0x1F != rn:
        return None

    dispatch_rva = position

    if base_rva is None:
        base_rva = table_rva

    #
    # The bound: cmp wI, #N ; b.hi default (b.hs: N entries)
    #

    bound_end = dispatch_rva

    clamp = None

    if word_at(dispatch_rva - 4) == 0xD503229F:

        # csdb: the index clamped against speculation before it
        clamp = (word_at(dispatch_rva - 8), word_at(dispatch_rva - 12))

        bound_end = dispatch_rva - 12

    # The register the bound is checked on
    checked_register = index_register

    # Where the lowest case would be subtracted
    bias_at = None

    w = word_at(dispatch_rva - 4) or 0

    if clamp is None and (w & 0xFFC003FF) == (0xB94003E0 | index_register):

        #
        # ldr wI, [sp, #slot]: the index is loaded again from the
        # stack slot the bound was checked on
        #

        slot = w & 0x003FFC00

        bound_end = dispatch_rva - 4

        before = word_at(bound_end - 12) or 0

        if (before & 0xFFFFFFE0) != (0xB94003E0 | slot):
            return None

        checked_register = before & 0x1F

        if word_at(bound_end - 16) != (0xB90003E0 | slot | checked_register):
            # Not stored to the slot directly before
            return None

        bias_at = bound_end - 20

    branch = word_at(bound_end - 4)

    compare = word_at(bound_end - 8)

    if branch is None or compare is None:
        return None

    if (branch & 0xFF000010) != 0x54000000:
        return None

    condition = branch & 0xF

    if condition not in (0x8, 0x2):
        return None

    default_rva = (
        bound_end - 4 + _sign_extend((branch >> 5) & 0x7FFFF, 19) * 4
    )

    if clamp is not None:

        # csel wI, wI, wzr, ls (lo after b.hs), after the same compare
        select, again = clamp

        if again != compare or select != (
            0x1A9F0000
            | ((0x9 if condition == 0x8 else 0x3) << 12)
            | (index_register << 5)
            | index_register
        ):
            return None

    # subs wzr / xzr, wI, #N (no shift)
    if (compare & 0x7FC0001F) != 0x7100001F:
        return None

    if (compare >> 5) & 0x1F != checked_register:
        return None

    count = (compare >> 10) & 0xFFF

    if condition == 0x8:
        count += 1

    if count < 2:
        return None

    #
    # The lowest case: sub wI, wJ, #bias directly before
    #

    bias = None

    w = word_at(bound_end - 12 if bias_at is None else bias_at)

    if (
        w is not None
        and (w & 0x7FC00000) == 0x51000000
        and w & 0x1F == checked_register
    ):
        bias = (w >> 10) & 0xFFF

    raw = read(table_rva, count * entry_size)

    if raw is None or len(raw) != count * entry_size:
        return None

    values = []
    targets = []

    for i in range(count):

        value = int.from_bytes(
            raw[i * entry_size:(i + 1) * entry_size], "little"
        )

        values.append(value)

        if signed:
            value = _sign_extend(value, 8 * entry_size)

        targets.append(base_rva + 4 * value)

    return {
        "dispatch_rva": dispatch_rva,
        "length": (br_rva - dispatch_rva) // 4 + 1,
        "bound_rva": bound_end - 8,
        "table_rva": table_rva,
        "base_rva": base_rva,
        "entry_size": entry_size,
        "signed": signed,
        "count": count,
        "bias": bias,
        "default_rva": default_rva,
        "values": values,
        "targets": targets,
    }


def _accessors(an):

    by_rva = an.code.by_rva

    disassembly = an.disassembly

    image = an.image

    def word_at(rva):

        location = by_rva.get(rva)

        if location is None:
            return None

        raw = bytes.fromhex(disassembly[location[0]][location[1]]["bytes"])

        if len(raw) != 4:
            return None

        return int.from_bytes(raw, "little")

    def read(rva, size):

        offset = image.offset_of(rva)

        if offset is None:
            return None

        end = image.offset_of(rva + size - 1)

        if end is None or end - offset != size - 1:
            return None

        return bytes(image.data[offset:offset + size])

    return word_at, read


def plausible(an, table):
    """
    Every entry leads to an instruction of the section the dispatch is
    in, and the table itself lies in that section.
    """

    section = an.image.section_of(table["dispatch_rva"])

    if section is None:
        return False

    lo = section["virtual_address"]

    hi = lo + min(section["virtual_size"], section["raw_size"])

    if not lo <= table["table_rva"] < hi:
        return False

    return all(
        lo <= target < hi and (target - lo) % 4 == 0
        for target in table["targets"] + [table["default_rva"]]
    )


def dispatch_at(an, dispatch_rva):
    """
    The jump table whose dispatch starts at dispatch_rva (its ADR), or
    None.
    """

    word_at, read = _accessors(an)

    for length in (4, 5):

        table = parse_dispatch(
            word_at, read, dispatch_rva + 4 * (length - 1)
        )

        if (
            table is not None
            and table["dispatch_rva"] == dispatch_rva
            and plausible(an, table)
        ):
            return table

    return None


def find_jump_tables(an):
    """
    Every jump table of the image that has the recognised form, in
    address order of the tables. Tables that overlap another one are
    left out (none is trusted then).
    """

    word_at, read = _accessors(an)

    found = []

    for instructions in an.disassembly.values():

        for ins in instructions:

            # br xN
            if not ins["bytes"].endswith("1fd6"):
                continue

            table = parse_dispatch(word_at, read, ins["rva"])

            if table is not None and plausible(an, table):
                found.append(table)

    found.sort(key=lambda t: t["table_rva"])

    def span(t):
        return (t["table_rva"], t["table_rva"] + t["count"] * t["entry_size"])

    kept = []

    for i, table in enumerate(found):

        lo, hi = span(table)

        if any(
            j != i and span(other)[0] < hi and lo < span(other)[1]
            for j, other in enumerate(found)
        ):
            continue

        kept.append(table)

    return kept


def partition(targets, default=None):
    """
    Which entries lead to the same place: for each entry the index of
    the first entry that leads where it does. With default, a second
    list says which entries lead where the default does.
    """

    first = {}

    classes = [first.setdefault(target, i) for i, target in enumerate(targets)]

    if default is None:
        return classes

    return classes, [target == default for target in targets]


def encode(table, target):
    """
    The entry value that leads to target, None when no value does.
    """

    delta = target - table["base_rva"]

    if delta % 4:
        return None

    value = delta // 4

    bits = 8 * table["entry_size"]

    if table["signed"]:

        if not -(1 << (bits - 1)) <= value < (1 << (bits - 1)):
            return None

        return value & ((1 << bits) - 1)

    if not 0 <= value < (1 << bits):
        return None

    return value
