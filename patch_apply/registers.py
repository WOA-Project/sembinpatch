# registers.py
#
# How the instructions around a place use the registers, compared with
# the instructions recorded around a patch: the evidence for a build
# that keeps a value of the patch's base in another register.

from __future__ import annotations

import arm64


_REGISTER_TOKEN = None


def _registers_of(op_str):
    """
    The general registers an operand string names, in order (numbers;
    "sp" and "zr" as such). Other registers are left out.
    """

    global _REGISTER_TOKEN

    if _REGISTER_TOKEN is None:

        import re

        _REGISTER_TOKEN = re.compile(
            r"\b(?:([wx])(30|[12][0-9]|[0-9])|([wx]zr)|(w?sp))\b"
        )

    found = []

    for match in _REGISTER_TOKEN.finditer(op_str.lower()):

        if match.group(2) is not None:
            found.append(int(match.group(2)))

        elif match.group(3) is not None:
            found.append("zr")

        else:
            found.append("sp")

    return found


def _decode(raw_hex):
    """
    (mnemonic, operands) of a recorded instruction, or None.
    """

    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

    for _address, _size, mnemonic, op_str in Cs(
        CS_ARCH_ARM64, CS_MODE_ARM
    ).disasm_lite(bytes.fromhex(raw_hex), 0):
        return (mnemonic, op_str)

    return None


# A renaming is accepted only when this many neighbours show it: one
# instruction next to the place (which a build that differs around it
# may have by chance) is not enough to write for another register.
MINIMUM_AGREEING = 2


def parallel_neighbours(target, entry, rva):
    """
    The neighbours of the instruction at rva that run in parallel
    with the instructions recorded around the patch (same
    instructions, registers aside), nearest first: [(side, distance,
    (mnemonic, operands) recorded, its registers, this build's
    instruction, its registers)]. None when rva is not an instruction
    of this build.
    """

    location = target.an.code.by_rva.get(rva)

    if location is None:
        return None

    name, index = location

    instructions = target.an.disassembly[name]

    lo, hi = target.an.code.bounds(name, index)

    sides = (
        (
            "before",
            -1,
            list(reversed(entry.get("instruction_bytes_before") or [])),
            list(reversed(entry.get("instruction_context_before") or [])),
        ),
        (
            "after",
            1,
            list(entry.get("instruction_bytes_after") or []),
            list(entry.get("instruction_context_after") or []),
        ),
    )

    #
    # The neighbours that run in parallel: (side, distance, recorded
    # instruction, its registers, this build's instruction, its
    # registers)
    #

    parallel = []

    for side, step, raws, texts in sides:

        for distance, (raw, text) in enumerate(zip(raws, texts), start=1):

            j = index + step * distance

            if not lo <= j < hi:
                break

            found = instructions[j]

            if found["canonical"] != text:
                # The two no longer run in parallel
                break

            decoded = _decode(raw)

            if decoded is None:
                break

            recorded_registers = _registers_of(decoded[1])
            found_registers = _registers_of(found["op_str"])

            if len(recorded_registers) != len(found_registers):
                break

            parallel.append((
                side,
                distance,
                decoded,
                recorded_registers,
                found,
                found_registers,
            ))

    # Nearest first, so that the evidence quoted is the closest
    parallel.sort(key=lambda item: item[1])

    return parallel


def identity_contradiction(target, entry, rva):
    """
    For a place whose instruction is, bit for bit, the one the patch
    records (so it names the registers of the patch's base): the
    reason why the code around it says that this build keeps the
    value in another register there, or None.

    The place was found by text that does not tell registers apart.
    Where a neighbour that runs in parallel with the recorded one
    names a register of the instruction and the recorded one names
    another at that position (or the reverse), this build has renamed
    the variable, and the instruction with the base's register is one
    for another variable. No neighbour has to confirm anything: only
    a contradiction counts.
    """

    parallel = parallel_neighbours(target, entry, rva)

    if parallel is None:
        return "the place is not an instruction of this build"

    used = {
        register
        for register in _registers_of(
            target.an.disassembly[
                target.an.code.by_rva[rva][0]
            ][target.an.code.by_rva[rva][1]]["op_str"]
        )
        if isinstance(register, int)
    }

    for (
        side, distance, decoded, recorded_registers, found,
        found_registers,
    ) in parallel:

        for register in sorted(used):

            if any(
                (a == register) != (b == register)
                for a, b in zip(recorded_registers, found_registers)
            ):

                return (
                    f"the instruction names x{register} as the "
                    f"patch's base does, but {distance} "
                    f"instruction(s) {side} the place the patch's "
                    f"base has '{decoded[0]} {decoded[1]}' and this "
                    f"build '{found['mnemonic']} {found['op_str']}': "
                    f"this build keeps another value in x{register} "
                    f"there"
                )

    return None


def renaming_evidence(target, entry, rva, renaming):
    """
    Whether the instructions around rva use the registers the way the
    recorded instructions around the patch do, under the renaming
    {register of the patch: register of this build}.

    The place was found by text in which every instruction's registers
    are numbered in their order of appearance, so that text does not
    say whether two instructions use the same register. On each side,
    as far as the recorded code and this build run in parallel, every
    neighbour has to name a renamed register exactly where this build
    names its counterpart: the renaming is one to one over all of
    them, not only at the nearest. At least MINIMUM_AGREEING
    neighbours have to name the register that way.

    Returns (True, text of the evidence) or (False, reason).
    """

    parallel = parallel_neighbours(target, entry, rva)

    if parallel is None:
        return (False, "the place is not an instruction of this build")

    notes = []

    for old, new in sorted(renaming.items()):

        if old == new:
            continue

        agreed = None

        agreeing = 0

        for (
            side, distance, decoded, recorded_registers, found,
            found_registers,
        ) in parallel:

            if (
                old not in recorded_registers
                and new not in found_registers
            ):
                continue

            if any(
                (a == old) != (b == new)
                for a, b in zip(recorded_registers, found_registers)
            ):

                return (
                    False,
                    f"x{old} of the patch would be x{new} here, "
                    f"but {distance} instruction(s) {side} the "
                    f"place the patch's base has "
                    f"'{decoded[0]} {decoded[1]}' and this build "
                    f"'{found['mnemonic']} {found['op_str']}', "
                    f"which use them differently",
                )

            agreeing += 1

            if agreed is None:

                agreed = (
                    f"'{found['mnemonic']} {found['op_str']}' "
                    f"{distance} instruction(s) {side} it, for "
                    f"'{decoded[0]} {decoded[1]}'"
                )

        if agreed is not None and agreeing < MINIMUM_AGREEING:

            return (
                False,
                f"x{old} of the patch would be x{new} here, but only "
                f"one instruction next to the place shows it "
                f"({agreed}); at least {MINIMUM_AGREEING} are needed "
                f"to write for another register",
            )

        if agreed is None:

            return (
                False,
                f"x{old} of the patch would be x{new} here, and no "
                f"instruction next to the place shows that this "
                f"build keeps the same value there",
            )

        notes.append(
            f"x{old} of the patch is x{new} in this build ({agreed})"
        )

    return (True, "; ".join(notes))


def same_but_registers(target, entry, rva, recorded_hex, found_hex):
    """
    True when the instruction found at rva (hex, file order) is the
    recorded one with other registers, of a kind whose registers can
    be told from its other fields, and the instructions around the
    place show the same renaming (renaming_evidence).
    """

    try:

        renaming = arm64.register_renaming(
            arm64.word(bytes.fromhex(recorded_hex)),
            arm64.word(bytes.fromhex(found_hex)),
        )

    except ValueError:
        return False

    return renaming_evidence(target, entry, rva, renaming)[0]
