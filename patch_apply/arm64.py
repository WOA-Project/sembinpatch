# arm64.py
#
# Re-encoding of the PC-relative fields of AArch64 instructions.
# Everything works on 32-bit little-endian instruction words.

from __future__ import annotations

from exceptions import (
    PatchApplyError,
)


NOP = 0xD503201F


class RelocationRangeError(PatchApplyError):
    """
    The new target does not fit the instruction's displacement field.
    """


def word(data: bytes) -> int:
    return int.from_bytes(data[:4], "little")


def pack(value: int) -> bytes:
    return (value & 0xFFFFFFFF).to_bytes(4, "little")


def _sign_extend(value: int, bits: int) -> int:

    if value & (1 << (bits - 1)):
        value -= 1 << bits

    return value


def _check(delta: int, bits: int, shift: int, what: str):

    if delta & ((1 << shift) - 1):
        raise RelocationRangeError(
            f"{what}: displacement {delta:#x} is not aligned"
        )

    limit = 1 << (bits - 1 + shift)

    if not -limit <= delta < limit:
        raise RelocationRangeError(
            f"{what}: displacement {delta:#x} out of range"
        )


#
# Classification
#

def is_branch26(w: int) -> bool:
    # B / BL
    return (w & 0x7C000000) == 0x14000000


def is_branch19(w: int) -> bool:
    # B.cond, CBZ / CBNZ
    return (
        (w & 0xFF000010) == 0x54000000
        or (w & 0x7E000000) == 0x34000000
    )


def is_branch14(w: int) -> bool:
    # TBZ / TBNZ
    return (w & 0x7E000000) == 0x36000000


def is_adr(w: int) -> bool:
    return (w & 0x9F000000) == 0x10000000


def is_adrp(w: int) -> bool:
    return (w & 0x9F000000) == 0x90000000


def is_literal_load(w: int) -> bool:
    return (w & 0x3B000000) == 0x18000000


def is_add_immediate(w: int) -> bool:
    # ADD (immediate), 32 or 64 bit, no flags
    return (w & 0x7F800000) == 0x11000000


def is_load_store_unsigned(w: int) -> bool:
    # LDR / STR family with an unsigned scaled 12-bit offset
    return (w & 0x3B000000) == 0x39000000


def is_pc_relative(w: int) -> bool:

    return (
        is_branch26(w)
        or is_branch19(w)
        or is_branch14(w)
        or is_adr(w)
        or is_adrp(w)
        or is_literal_load(w)
    )


#
# Decoding
#

def branch_target(w: int, pc: int) -> int | None:
    """
    Destination of a PC-relative branch, ADR or literal load at pc.
    For ADRP this is the page address. None for anything else.
    """

    if is_branch26(w):
        return pc + _sign_extend(w & 0x03FFFFFF, 26) * 4

    if is_branch19(w) or is_literal_load(w):
        return pc + _sign_extend((w >> 5) & 0x7FFFF, 19) * 4

    if is_branch14(w):
        return pc + _sign_extend((w >> 5) & 0x3FFF, 14) * 4

    if is_adr(w) or is_adrp(w):

        imm = _sign_extend(
            (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3),
            21,
        )

        if is_adrp(w):
            return (pc & ~0xFFF) + (imm << 12)

        return pc + imm

    return None


def load_store_scale(w: int) -> int:
    """
    Byte size the 12-bit offset of a load / store is scaled by.
    """

    size = w >> 30

    is_vector = (w >> 26) & 1

    opc = (w >> 22) & 3

    if is_vector and size == 0 and opc & 2:
        return 16

    return 1 << size


def low12(w: int) -> int | None:
    """
    The offset an ADD or load / store adds to its base register.
    """

    if is_add_immediate(w):

        if (w >> 22) & 1:
            return None

        return (w >> 10) & 0xFFF

    if is_load_store_unsigned(w):
        return ((w >> 10) & 0xFFF) * load_store_scale(w)

    return None


#
# Encoding
#

def retarget(w: int, pc: int, target: int) -> int:
    """
    The same instruction, at pc, pointing at target.
    """

    delta = target - pc

    if is_branch26(w):

        _check(delta, 26, 2, "B/BL")

        return (w & 0xFC000000) | ((delta >> 2) & 0x03FFFFFF)

    if is_branch19(w) or is_literal_load(w):

        _check(delta, 19, 2, "19-bit branch")

        return (w & 0xFF00001F) | (((delta >> 2) & 0x7FFFF) << 5)

    if is_branch14(w):

        _check(delta, 14, 2, "TBZ/TBNZ")

        return (w & 0xFFF8001F) | (((delta >> 2) & 0x3FFF) << 5)

    if is_adr(w):

        _check(delta, 21, 0, "ADR")

        return _set_adr_immediate(w, delta)

    if is_adrp(w):

        pages = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12

        _check(pages, 21, 0, "ADRP")

        return _set_adr_immediate(w, pages)

    raise PatchApplyError(
        f"Instruction {w:#010x} has no PC-relative field"
    )


def _set_adr_immediate(w: int, imm: int) -> int:

    imm &= 0x1FFFFF

    return (
        (w & 0x9F00001F)
        | ((imm & 3) << 29)
        | ((imm >> 2) << 5)
    )


def set_low12(w: int, value: int) -> int:
    """
    The same ADD or load / store with a new low-12 offset.
    """

    value &= 0xFFF

    if is_add_immediate(w):

        if (w >> 22) & 1:
            raise PatchApplyError(
                "ADD with a shifted immediate cannot "
                "carry a page offset"
            )

        return (w & 0xFFC003FF) | (value << 10)

    if is_load_store_unsigned(w):

        scale = load_store_scale(w)

        if value % scale:
            raise RelocationRangeError(
                f"Page offset {value:#x} is not a multiple "
                f"of the access size {scale}"
            )

        return (w & 0xFFC003FF) | ((value // scale) << 10)

    raise PatchApplyError(
        f"Instruction {w:#010x} has no low-12 field"
    )


def adr_to_adrp_add(w: int, pc: int, target: int) -> tuple[int, int]:
    """
    Replace 'NOP; ADR Xd, target' (the ADR at pc, the NOP at pc - 4)
    by 'ADRP Xd, page; ADD Xd, Xd, lo12', which reaches +-4 GB.
    Returns the two instruction words.
    """

    rd = w & 0x1F

    adrp = retarget(0x90000000 | rd, pc - 4, target)

    add = 0x91000000 | ((target & 0xFFF) << 10) | (rd << 5) | rd

    return (adrp, add)


#
# Register renaming
#
# Another build of a function may keep a variable in another register.
# An instruction of one of the classes below consists of an operation,
# register fields and an immediate; a patch that only changes the
# immediate can then be made in the build's own instruction.
#
# (name, mask, value, register fields [(shift, kind)], immediate bits)
# Register 31 is the stack pointer or the zero register, depending on
# the class and the field; it is never renamed.
#

_REGISTER_CLASSES = (
    # ADD / SUB / CMP / CMN (immediate)
    ("add_sub_immediate", 0x1F800000, 0x11000000,
     ((0, "x"), (5, "x")), 0x007FFC00),
    # AND / ORR / EOR / TST (immediate)
    ("logical_immediate", 0x1F800000, 0x12000000,
     ((0, "x"), (5, "x")), 0x007FFC00),
    # MOVN / MOVZ / MOVK
    ("move_wide", 0x1F800000, 0x12800000,
     ((0, "x"),), 0x007FFFE0),
    # SBFM / BFM / UBFM (shifts, extensions, bit fields)
    ("bitfield", 0x1F800000, 0x13000000,
     ((0, "x"), (5, "x")), 0x007FFC00),
    # LDR / STR of a general register, unsigned scaled offset
    ("load_store_unsigned", 0x3F000000, 0x39000000,
     ((0, "x"), (5, "x")), 0x003FFC00),
    # LDP / STP of general registers
    ("load_store_pair", 0x3E000000, 0x28000000,
     ((0, "x"), (5, "x"), (10, "x")), 0x003F8000),
    # CCMP / CCMN (immediate)
    ("conditional_compare_immediate", 0x1FE00C10, 0x1A400800,
     ((5, "x"),), 0x001F0000),
)

# Registers with a fixed role (platform register, frame pointer, link
# register): a build does not keep a variable of another build's
# general register in one of these, nor the reverse
_FIXED_REGISTERS = (18, 29, 30, 31)


def register_class(w: int):
    """
    The table entry of an instruction word, None when it is of none of
    the classes.
    """

    if (w & 0xFFC00000) == 0xF9800000:
        # PRFM: the low field is a prefetch operation, not a register
        return None

    for entry in _REGISTER_CLASSES:

        if (w & entry[1]) == entry[2]:
            return entry

    return None


def register_renaming(a: int, b: int) -> dict:
    """
    {register of a: register of b} when b is the instruction a with its
    registers renamed one to one and nothing else changed. Registers
    that are the same in both are included. ValueError with the reason
    otherwise.
    """

    entry = register_class(a)

    if entry is None or register_class(b) is not entry:
        raise ValueError(
            "the instruction is not of a kind whose registers can be "
            "told from its other fields"
        )

    _name, _mask, _value, fields, _immediate = entry

    register_bits = 0

    for shift, _kind in fields:
        register_bits |= 0x1F << shift

    if (a ^ b) & ~register_bits:
        raise ValueError(
            "the instructions differ in more than their registers"
        )

    forward = {}
    backward = {}

    for shift, _kind in fields:

        ra = (a >> shift) & 0x1F
        rb = (b >> shift) & 0x1F

        if ra != rb and (
            ra in _FIXED_REGISTERS or rb in _FIXED_REGISTERS
        ):
            raise ValueError(
                f"register {ra} would become register {rb}, and one of "
                f"them has a fixed role (x18, x29, x30, sp / zr)"
            )

        if forward.setdefault(ra, rb) != rb or (
            backward.setdefault(rb, ra) != ra
        ):
            raise ValueError(
                "the registers do not correspond one to one"
            )

    return forward


def transplant_registers(original: int, patched: int, found: int):
    """
    A patch changes `original` into `patched`; the build being patched
    has `found` at that place, which is `original` with other
    registers. Returns (word, renaming): `patched` with the registers
    of `found`.

    Only where the patch changes nothing but the immediate of the
    instruction: the result then reads and writes exactly the registers
    `found` reads and writes, whatever the code around it does.
    ValueError with the reason otherwise.
    """

    entry = register_class(original)

    if (
        entry is None
        or register_class(patched) is not entry
        or register_class(found) is not entry
    ):
        raise ValueError(
            "the patch does not just change a constant of an "
            "instruction whose registers can be told from its other "
            "fields"
        )

    if (original ^ patched) & ~entry[4]:
        raise ValueError(
            "the patch changes more than a constant of the "
            "instruction (a register or the operation)"
        )

    renaming = register_renaming(original, found)

    return (found ^ original ^ patched, renaming)
