import base64
import bisect
import collections
import hashlib
import itertools
import json
import math
import re
import struct
import sys
import time

import pefile

import addrmap
import jumptable
import graphid

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM


###############################################################################
# CONFIG
###############################################################################

#
# Instruction context
#

ARM64_CONTEXT = 10

# Window radii for the multi-context signatures (PG-19)
CONTEXT_RADII = (2, 4, 6, 10)

# How far (in instructions, inside the function) anchors are collected
ANCHOR_RADIUS = 32

ANCHOR_LIMIT = 8

# Strings kept on each side of a block (string_order)
STRING_ORDER_LIMIT = 16

# Other uses of a structure field recorded for a patched instruction
FIELD_WITNESSES = 12

# Instructions kept on each side of a block (alignment)
ALIGNMENT_REACH = 256

# Hexadecimal digits kept of each instruction shape hash
SHAPE_DIGITS = 4

_SHAPE_RE = re.compile(r"#-?(?:0X[0-9A-F]+|\d+)")

# Instructions hashed at a branch target (PG-22)
BRANCH_TARGET_SIGNATURE_LENGTH = 4

# Context radius folded into a semantic block ID (PG-23)
BLOCK_ID_RADIUS = 4

#
# Data context
#

DATA_CONTEXT = 16
DATA_MERGE_GAP = 16

# Window sizes for the surrounding pattern hashes (PG-29)
DATA_PATTERN_SIZES = (4, 8, 16, 32, 64)

# Match counts stop here; this value means "at least this many"
MATCH_CAP = 1000

# Reach of string / relocation / reference association for data patches
DATA_STRING_REACH = 512
DATA_RELOCATION_REACH = 64
DATA_REFERENCE_REACH = 0x1000

STRING_LIMIT = 96

#
# PE
#

IMAGE_FILE_MACHINE_ARM64 = 0xAA64

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000

IMAGE_REL_BASED_DIR64 = 10

SKIPDATA_MNEMONIC = ".byte"

START_TIME = time.time()

# Set to False to silence progress output when used as a library
VERBOSE = True

# Version of the patch.json layout this script writes
FORMAT_VERSION = 3

# Bytes of surrounding data stored with each data patch
DATA_WIDE_CONTEXT = 64


def progress(msg):

    if not VERBOSE:
        return

    elapsed = time.time() - START_TIME

    print(
        f"[{elapsed:8.1f}s] {msg}",
        flush=True
    )


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(lines):

    return hashlib.sha256(
        "\n".join(lines).encode("utf-8")
    ).hexdigest()[:16]


def uniqueness_score(matches):
    """
    1.0 for a unique match, falling as 1/n. 0.0 when nothing matched.
    """

    if not matches:
        return 0.0

    return round(1.0 / matches, 4)


###############################################################################
# SECTION CHARACTERIZATION
###############################################################################

def calculate_entropy(data):

    if not data:
        return 0.0

    length = len(data)

    entropy = 0.0

    for count in collections.Counter(data).values():

        p = count / length

        entropy -= p * math.log2(p)

    return entropy


def arm64_code_score(data):
    """
    Informational only. Whether a section is treated as code is decided
    by its characteristics, not by this score.
    """

    sample = data[:1024 * 1024]
    sample = sample[:len(sample) & ~3]

    if len(sample) < 256:
        return {
            "score": 0.0,
            "instruction_density": 0.0,
            "branch_ratio": 0.0
        }

    entropy = calculate_entropy(sample)

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    #
    # Without skipdata the decoder stops at the first undecodable
    # word, which made the density of a real code section read 0.0.
    #
    md.skipdata = True

    instructions = 0
    branches = 0

    for _address, _size, mnemonic, _op_str in md.disasm_lite(sample, 0):

        # udf #0 is zero padding, not code.
        if mnemonic in (SKIPDATA_MNEMONIC, "udf"):
            continue

        instructions += 1

        if is_control_transfer(mnemonic):
            branches += 1

    instruction_density = (instructions * 4) / len(sample)

    branch_ratio = (
        branches / instructions
        if instructions
        else 0.0
    )

    score = 0.0

    if entropy > 5.5:
        score += 0.4
    elif entropy > 4.5:
        score += 0.2

    score += min(instruction_density, 1.0) * 0.4

    score += min(branch_ratio * 10.0, 0.2)

    return {
        "score": round(score, 3),
        "instruction_density": round(instruction_density, 3),
        "branch_ratio": round(branch_ratio, 3)
    }


def harvest_strings(data):

    ascii_count = len(
        re.findall(rb"[\x20-\x7e]{4,}", data)
    )

    utf16_count = len(
        re.findall(rb"(?:[\x20-\x7e]\x00){4,}", data)
    )

    return (ascii_count, utf16_count)


def is_code_section(section_info):

    return bool(
        section_info["characteristics"]
        & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)
    )


def section_bytes(file_data, section_info):

    start = section_info["raw_offset"]

    return file_data[start:start + section_info["raw_size"]]


def characterize_section(file_data, section_info):

    data = section_bytes(file_data, section_info)

    code_info = arm64_code_score(data)

    ascii_count, utf16_count = harvest_strings(data)

    if is_code_section(section_info):
        section_type = "arm64_code"
    elif (ascii_count + utf16_count) > 10:
        section_type = "string_heavy"
    else:
        section_type = "binary_data"

    return {
        "section": section_info["name"],
        "type": section_type,
        "entropy": round(calculate_entropy(data), 2),
        "code_score": code_info["score"],
        "instruction_density": code_info["instruction_density"],
        "branch_ratio": code_info["branch_ratio"],
        "ascii_strings": ascii_count,
        "utf16_strings": utf16_count
    }


###############################################################################
# PE INVENTORY
###############################################################################

def section_name(section):

    return (
        section.Name
        .decode(errors="ignore")
        .rstrip("\0")
    )


def exclude_moved_unwind_table(pe, original_sections, modified_sections):
    """
    A patched file whose unwind table did not fit in its section has
    the whole table at the end of an added section (patch_apply writes
    it there). That copy belongs to this build, not to the patch:
    the added section is taken up to where the table starts. The
    entries of the added functions are still read from the table.
    """

    index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]

    directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[index]

    start = directory.VirtualAddress

    end = start + directory.Size

    for name, s in modified_sections.items():

        if name in original_sections:
            continue

        base = s["virtual_address"]

        used = base + max(s["virtual_size"], s["raw_size"])

        # Inside the added section, after its own content, and
        # nothing but alignment behind it
        if not (
            directory.Size
            and base < start
            and end <= used
            and used - end < 0x200
        ):
            continue

        kept = start - base

        progress(
            f"{name}: unwind table of this build at {start:#x} "
            f"({directory.Size:,} bytes) left out of the added section"
        )

        s["virtual_size"] = min(s["virtual_size"], kept)
        s["raw_size"] = min(s["raw_size"], kept)


def build_section_map(pe):

    result = {}

    for section in pe.sections:

        name = section_name(section)

        result[name] = {
            "name": name,
            "raw_offset": section.PointerToRawData,
            "raw_size": section.SizeOfRawData,
            "virtual_address": section.VirtualAddress,
            "virtual_size": section.Misc_VirtualSize,
            "characteristics": section.Characteristics
        }

    return result


def capture_data_directories(pe):

    result = []

    for index, directory in enumerate(
        pe.OPTIONAL_HEADER.DATA_DIRECTORY
    ):
        result.append({
            "index": index,
            "virtual_address": directory.VirtualAddress,
            "size": directory.Size,
        })

    return result


def rva_to_section_offset(pe, rva):

    for section in pe.sections:

        start = section.VirtualAddress

        end = start + max(
            section.Misc_VirtualSize,
            section.SizeOfRawData
        )

        if start <= rva < end:
            return (section_name(section), rva - start)

    return ("<unknown>", rva)


def enumerate_relocations(pe):

    result = set()

    if not hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
        return result

    for block in pe.DIRECTORY_ENTRY_BASERELOC:

        for entry in block.entries:

            name, offset = rva_to_section_offset(pe, entry.rva)

            result.add((name, offset, entry.type))

    return result


def overlay_start(sections):

    return max(
        s["raw_offset"] + s["raw_size"]
        for s in sections.values()
    )


_ASCII_AT_RE = re.compile(
    rb"[\x09\x0a\x0d\x20-\x7e]{4,%d}" % STRING_LIMIT
)

_SHORT_STRING_RE = re.compile(rb"([A-Za-z0-9_]{2,3})\x00")

_UTF16_AT_RE = re.compile(
    rb"(?:[\x20-\x7e]\x00){4,%d}" % STRING_LIMIT
)

_ASCII_SCAN_RE = re.compile(rb"[\x20-\x7e]{5,}")

_UTF16_SCAN_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")


class Image:
    """
    One PE file with the lookups the analysis needs: address
    translation, strings, relocated pointer slots and imports.
    """

    def __init__(self, pe, data, sections):

        self.pe = pe
        self.data = data
        self.sections = sections

        self.image_base = pe.OPTIONAL_HEADER.ImageBase

        #
        # RVAs of 64-bit pointers fixed up by the loader
        #

        self.reloc_slots = sorted(
            entry.rva
            for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", [])
            for entry in block.entries
            if entry.type == IMAGE_REL_BASED_DIR64
        )

        self.reloc_set = set(self.reloc_slots)

        #
        # Import address table slot RVA -> (dll, name)
        #

        self.imports = {}

        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):

            dll = entry.dll.decode(errors="ignore")

            for imp in entry.imports:

                name = (
                    imp.name.decode(errors="ignore")
                    if imp.name
                    else f"ordinal_{imp.ordinal}"
                )

                self.imports[imp.address - self.image_base] = (dll, name)

        self._string_cache = {}

    def section_of(self, rva):

        for s in self.sections.values():

            start = s["virtual_address"]

            if start <= rva < start + max(
                s["virtual_size"],
                s["raw_size"]
            ):
                return s

        return None

    def offset_of(self, rva):
        """
        File offset of an RVA, None when it has no bytes in the file.
        """

        s = self.section_of(rva)

        if s is None:
            return None

        delta = rva - s["virtual_address"]

        if delta >= s["raw_size"]:
            return None

        return s["raw_offset"] + delta

    def locate(self, rva):

        s = self.section_of(rva)

        if s is None:
            return {
                "rva": hex(rva),
                "section": None,
                "section_offset": None
            }

        return {
            "rva": hex(rva),
            "section": s["name"],
            "section_offset": hex(rva - s["virtual_address"])
        }

    def pointer_at(self, rva):
        """
        RVA stored in the 64-bit pointer at this RVA.
        """

        offset = self.offset_of(rva)

        if offset is None or offset + 8 > len(self.data):
            return None

        value = struct.unpack_from("<Q", self.data, offset)[0]

        return value - self.image_base

    def string_at(self, rva):
        """
        (encoding, text) when a printable string starts at this RVA.
        """

        offset = self.offset_of(rva)

        if offset is None:
            return None

        chunk = self.data[offset:offset + 2 * STRING_LIMIT]

        match = _ASCII_AT_RE.match(chunk)

        if match:
            return ("ascii", match.group().decode("ascii"))

        match = _UTF16_AT_RE.match(chunk)

        if match:
            return ("utf-16le", match.group().decode("utf-16le"))

        return None

    def strings_in_section(self, name):
        """
        Sorted [(section offset, byte length, encoding, text)].
        """

        if name not in self._string_cache:

            data = section_bytes(self.data, self.sections[name])

            found = []

            for match in _ASCII_SCAN_RE.finditer(data):
                found.append((
                    match.start(),
                    len(match.group()),
                    "ascii",
                    match.group().decode("ascii")[:STRING_LIMIT]
                ))

            for match in _UTF16_SCAN_RE.finditer(data):
                found.append((
                    match.start(),
                    len(match.group()),
                    "utf-16le",
                    match.group().decode("utf-16le")[:STRING_LIMIT]
                ))

            found.sort()

            self._string_cache[name] = found

        return self._string_cache[name]


###############################################################################
# FUNCTION MAP
###############################################################################

def parse_pdata(pe, file_data):
    """
    Read the ARM64 exception table: one
    (start RVA, length, flag, unwind word) per entry.

    flag 0      UnwindData is the RVA of an .xdata record whose first
                word holds the function length in its low 18 bits
    flag 1, 2   packed unwind data, function length in bits 2..12
                (2 means a fragment without a prolog)

    Lengths are stored in units of 4 bytes.
    """

    index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]

    directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[index]

    if not directory.VirtualAddress or not directory.Size:
        return []

    table = pe.get_offset_from_rva(directory.VirtualAddress)

    entries = []

    for i in range(directory.Size // 8):

        offset = table + i * 8

        if offset + 8 > len(file_data):
            break

        begin, unwind = struct.unpack_from("<II", file_data, offset)

        if begin == 0:
            continue

        flag = unwind & 3

        if flag == 0:

            try:
                xdata = pe.get_offset_from_rva(unwind)
                header = struct.unpack_from("<I", file_data, xdata)[0]
            except Exception:
                continue

            length = (header & 0x3FFFF) * 4

        else:

            length = ((unwind >> 2) & 0x7FF) * 4

        if length:
            entries.append((begin, length, flag, unwind))

    return entries


def build_function_map(pe, file_data, sections):
    """
    Function ranges of the image, sorted by start RVA.

    .pdata gives exact starts and lengths for every function that has
    unwind information. Leaf functions have none, so direct BL targets
    that land outside every .pdata range are added as extra starts;
    their end is only an estimate (the next known start).
    """

    code_sections = [
        s
        for s in sections.values()
        if is_code_section(s)
    ]

    def code_section_of(rva):

        for s in code_sections:

            if (
                s["virtual_address"]
                <= rva
                < s["virtual_address"] + s["raw_size"]
            ):
                return s

        return None

    #
    # .pdata ranges
    #

    functions = []

    for begin, length, flag, _unwind in sorted(
        set(parse_pdata(pe, file_data))
    ):

        section = code_section_of(begin)

        if section is None:
            continue

        functions.append({
            "start": begin,
            "end": begin + length,
            "section": section["name"],
            "source": "pdata",
            "pdata_flag": flag
        })

    for current, following in zip(functions, functions[1:]):
        current["end"] = min(current["end"], following["start"])

    pdata_starts = [f["start"] for f in functions]

    def in_pdata_range(rva):

        i = bisect.bisect_right(pdata_starts, rva) - 1

        return i >= 0 and rva < functions[i]["end"]

    #
    # Direct call targets outside .pdata. Only words inside .pdata
    # ranges are scanned, so embedded data is never read as a call.
    #

    extra_starts = set()

    for f in functions:

        section = sections[f["section"]]

        base = section["virtual_address"]
        raw = section["raw_offset"]

        for rva in range(f["start"], f["end"], 4):

            offset = raw + (rva - base)

            if offset + 4 > len(file_data):
                break

            w = struct.unpack_from("<I", file_data, offset)[0]

            if (w & 0xFC000000) != 0x94000000:
                continue

            imm = w & 0x03FFFFFF

            if imm & 0x02000000:
                imm -= 0x04000000

            target = rva + imm * 4

            if (
                code_section_of(target) is not None
                and not in_pdata_range(target)
            ):
                extra_starts.add(target)

    entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint

    if (
        code_section_of(entry_point) is not None
        and not in_pdata_range(entry_point)
    ):
        extra_starts.add(entry_point)

    all_starts = sorted(set(pdata_starts) | extra_starts)

    for start in sorted(extra_starts):

        section = code_section_of(start)

        end = section["virtual_address"] + section["raw_size"]

        i = bisect.bisect_right(all_starts, start)

        if i < len(all_starts):
            end = min(end, all_starts[i])

        functions.append({
            "start": start,
            "end": end,
            "section": section["name"],
            "source": "call_target",
            "pdata_flag": None
        })

    functions.sort(key=lambda f: f["start"])

    for index, f in enumerate(functions):
        f["index"] = index
        f["section_offset"] = (
            f["start"] - sections[f["section"]]["virtual_address"]
        )
        f["first_index"] = None
        f["end_index"] = None
        f["instruction_count"] = None
        f["semantic_fingerprint"] = None
        f["bytes_fingerprint"] = None
        f["entropy"] = None
        f["code_ratio"] = None

    return functions


def assign_functions(instructions, functions):
    """
    Tag every disassembled instruction with the index of its enclosing
    function (None outside every function) and describe each function
    that was covered:

        first_index, end_index   its slice of this instruction list
        semantic_fingerprint     canonical text, address independent
        bytes_fingerprint        bytes with PC-relative fields masked
        entropy                  of its raw bytes
        code_ratio               share of words that decode as code
    """

    starts = [f["start"] for f in functions]

    members = {}

    for position, ins in enumerate(instructions):

        i = bisect.bisect_right(starts, ins["rva"]) - 1

        if i >= 0 and ins["rva"] < functions[i]["end"]:

            ins["function"] = i

            members.setdefault(i, []).append(position)

        else:

            ins["function"] = None

    for i, positions in members.items():

        f = functions[i]

        body = instructions[positions[0]:positions[-1] + 1]

        f["first_index"] = positions[0]
        f["end_index"] = positions[-1] + 1

        f["instruction_count"] = len(body)

        f["semantic_fingerprint"] = fingerprint(
            [x["canonical"] for x in body]
        )

        f["bytes_fingerprint"] = fingerprint(
            [x["masked"] for x in body]
        )

        f["entropy"] = round(
            calculate_entropy(
                bytes.fromhex("".join(x["bytes"] for x in body))
            ),
            2
        )

        f["code_ratio"] = round(
            sum(
                1
                for x in body
                if x["mnemonic"] not in (SKIPDATA_MNEMONIC, "udf")
            ) / len(body),
            3
        )


def build_call_graph(disassembly, functions):
    """
    Direct call edges between the functions of the original image.

    disassembly: {section name: instructions tagged by assign_functions}

    An edge is a BL, or a B that lands exactly on the start of another
    function (a tail call). Indirect calls (BLR, including calls
    through the import table) are not edges.

    Each function gets:

        calls                   [(callee index, kind)] in call-site order
        callers                 {caller index: number of call sites}
        unresolved_calls        BLs whose target is in no known function
        call_graph_hash         callee semantic fingerprints in call
                                order; independent of this function's
                                own body, None for a function that makes
                                no direct calls
        call_graph_shape_hash   call-site, callee and caller counts plus
                                the degrees of each callee; no code
                                content at all
    """

    starts = [f["start"] for f in functions]

    for f in functions:
        f["calls"] = []
        f["callers"] = {}
        f["unresolved_calls"] = 0

    for instructions in disassembly.values():

        for ins in instructions:

            caller = ins.get("function")

            if caller is None:
                continue

            mnemonic = ins["mnemonic"]

            if mnemonic not in ("bl", "b"):
                continue

            target = extract_branch_target(ins["op_str"])

            callee = None

            if target is not None:

                i = bisect.bisect_right(starts, target) - 1

                if i >= 0 and target < functions[i]["end"]:
                    callee = i

            if mnemonic == "b":

                if (
                    callee is None
                    or callee == caller
                    or target != functions[callee]["start"]
                ):
                    continue

                kind = "tail_call"

            else:

                if callee is None:
                    functions[caller]["unresolved_calls"] += 1
                    continue

                kind = "call"

            functions[caller]["calls"].append((callee, kind))

            callers = functions[callee]["callers"]

            callers[caller] = callers.get(caller, 0) + 1

    def degrees(f):
        return (
            len(f["callers"]),
            len({callee for callee, _kind in f["calls"]})
        )

    for f in functions:

        f["call_graph_hash"] = None

        if f["calls"]:

            f["call_graph_hash"] = fingerprint([
                f"{kind}:{functions[callee]['semantic_fingerprint']}"
                for callee, kind in f["calls"]
            ])

        callees = {callee for callee, _kind in f["calls"]}

        f["call_graph_shape_hash"] = fingerprint(
            [
                f"sites={len(f['calls'])}",
                f"callees={len(callees)}",
                f"callers={len(f['callers'])}",
            ]
            + sorted(
                "%d/%d" % degrees(functions[callee])
                for callee in callees
            )
        )


def count_function_fingerprints(functions):

    counts = {
        "semantic": {},
        "bytes": {},
        "call_graph": {},
        "call_graph_shape": {}
    }

    for f in functions:

        for key, field in (
            ("semantic", "semantic_fingerprint"),
            ("bytes", "bytes_fingerprint"),
            ("call_graph", "call_graph_hash"),
            ("call_graph_shape", "call_graph_shape_hash"),
        ):
            value = f.get(field)

            if value is not None:
                counts[key][value] = counts[key].get(value, 0) + 1

    return counts


###############################################################################
# CODE INDEX
###############################################################################

class CodeIndex:
    """
    Answers "how many places in the original image look like this?"
    for instruction windows and sequences.

    Windows never cross a function boundary: the neighbouring function
    may be a different one in another build.
    """

    KEYS = ("canonical", "masked")

    def __init__(self, disassembly, functions):

        self.disassembly = disassembly
        self.functions = functions

        self.by_rva = {}

        self.by_key = {key: {} for key in self.KEYS}

        for name, instructions in disassembly.items():

            for i, ins in enumerate(instructions):

                self.by_rva[ins["rva"]] = (name, i)

                for key in self.KEYS:
                    self.by_key[key].setdefault(
                        ins[key], []
                    ).append((name, i))

    def bounds(self, name, i):

        instructions = self.disassembly[name]

        f = instructions[i].get("function")

        if f is None:
            return (0, len(instructions))

        return (
            self.functions[f]["first_index"],
            self.functions[f]["end_index"]
        )

    def window(self, name, i, radius, key):

        lo, hi = self.bounds(name, i)

        instructions = self.disassembly[name]

        before = [
            x[key]
            for x in instructions[max(lo, i - radius):i]
        ]

        after = [
            x[key]
            for x in instructions[i + 1:min(hi, i + radius + 1)]
        ]

        return (before, after)

    def count_windows(self, name, i, radius, key):
        """
        Number of instructions in the image whose window matches this
        one, for the full window and for each side alone.
        """

        instructions = self.disassembly[name]

        before, after = self.window(name, i, radius, key)

        counts = {"both": 0, "before": 0, "after": 0}

        for cname, ci in self.by_key[key][instructions[i][key]]:

            candidates = self.disassembly[cname]

            #
            # Cheap test on the direct neighbours first
            #

            may_before = (
                not before
                or (ci > 0 and candidates[ci - 1][key] == before[-1])
            )

            may_after = (
                not after
                or (
                    ci + 1 < len(candidates)
                    and candidates[ci + 1][key] == after[0]
                )
            )

            if not may_before and not may_after:
                continue

            cbefore, cafter = self.window(cname, ci, radius, key)

            same_before = cbefore == before
            same_after = cafter == after

            if same_before:
                counts["before"] += 1

            if same_after:
                counts["after"] += 1

            if same_before and same_after:
                counts["both"] += 1

        return counts

    def count_sequence(self, name, i, length, key):
        """
        Number of places where this run of instructions occurs.
        """

        instructions = self.disassembly[name]

        sequence = [x[key] for x in instructions[i:i + length]]

        count = 0

        for cname, ci in self.by_key[key][sequence[0]]:

            candidates = self.disassembly[cname]

            if [
                x[key]
                for x in candidates[ci:ci + length]
            ] == sequence:
                count += 1

        return count


class Analysis:
    """
    Everything known about the original image, shared by the patch
    generators.
    """

    def __init__(self, image, functions, disassembly):

        self.image = image
        self.functions = functions
        self.disassembly = disassembly

        self.starts = [f["start"] for f in functions]

        self.fingerprint_counts = count_function_fingerprints(functions)

        self.code = CodeIndex(disassembly, functions)

        #
        # Address -> instructions that reference it (ADRP pairs, ADR,
        # literal loads)
        #

        self.code_refs = {}

        for instructions in disassembly.values():

            for ins in instructions:

                if ins["ref"] is not None:
                    self.code_refs.setdefault(
                        ins["ref"], []
                    ).append(ins)

        self.code_ref_targets = sorted(self.code_refs)

        #
        # Address -> relocated pointer slots that hold it
        #

        self.pointer_refs = {}

        for slot in image.reloc_slots:

            target = image.pointer_at(slot)

            if target is not None:
                self.pointer_refs.setdefault(target, []).append(slot)

        self.pointer_targets = sorted(self.pointer_refs)

        self._jump_tables = None

    @property
    def jump_tables(self):
        """
        The recognised jump tables of switch statements (jumptable.py),
        in address order.
        """

        if self._jump_tables is None:
            self._jump_tables = jumptable.find_jump_tables(self)

        return self._jump_tables

    def jump_table_at(self, rva):
        """
        The jump table that has an entry at this address, or None.
        """

        tables = self.jump_tables

        i = bisect.bisect_right(
            [t["table_rva"] for t in tables], rva
        ) - 1

        if i >= 0 and rva < (
            tables[i]["table_rva"]
            + tables[i]["count"] * tables[i]["entry_size"]
        ):
            return tables[i]

        return None

    def function_at(self, rva):

        i = bisect.bisect_right(self.starts, rva) - 1

        if i >= 0 and rva < self.functions[i]["end"]:
            return self.functions[i]

        return None

    def function_is_unique(self, f):

        return self.fingerprint_counts["semantic"].get(
            f["semantic_fingerprint"], 0
        ) == 1

    def function_reference(self, f, rva):
        """
        Version-independent pointer to a position inside a function.
        """

        return {
            "function_start_rva": hex(f["start"]),
            "function_offset": hex(rva - f["start"]),
            "function_semantic_fingerprint": f["semantic_fingerprint"],
            "function_fingerprint_unique": self.function_is_unique(f)
        }

    def describe_address(self, rva):
        """
        What an address of the original image is, in terms that can be
        found again in another build.
        """

        if rva is None:
            return None

        image = self.image

        out = image.locate(rva)

        section = image.section_of(rva)

        if section is None:
            out["kind"] = "unmapped"
            return out

        imported = image.imports.get(rva)

        if imported:
            out["kind"] = "import"
            out["dll"] = imported[0]
            out["name"] = imported[1]
            return out

        f = self.function_at(rva)

        if f is not None:

            out["kind"] = "function" if rva == f["start"] else "code"
            out.update(self.function_reference(f, rva))

            location = self.code.by_rva.get(rva)

            if location is not None:

                # The instruction and its neighbours, to find the
                # place again when the function has changed
                name, index = location

                before, after = self.code.window(
                    name, index, ARM64_CONTEXT, "canonical"
                )

                out["canonical"] = (
                    self.disassembly[name][index]["canonical"]
                )
                out["context_before"] = before
                out["context_after"] = after

            return out

        text = image.string_at(rva)

        if text:
            out["kind"] = "string"
            out["encoding"] = text[0]
            out["string"] = text[1]
            return out

        out["kind"] = "code" if is_code_section(section) else "data"

        return out

    def referencing_functions(self, rva, limit=4):
        """
        Functions whose code takes the address rva.
        """

        result = []

        for ins in self.code_refs.get(rva, [])[:limit]:

            if ins.get("function") is None:
                continue

            result.append(
                self.function_reference(
                    self.functions[ins["function"]],
                    ins["rva"]
                )
            )

        return result


def describe_call_edges(f, functions):
    """
    Callee and caller lists of one function, each entry identified by
    start RVA and semantic fingerprint.
    """

    callees = {}

    for callee, kind in f["calls"]:

        entry = callees.setdefault(
            (callee, kind),
            {
                "start_rva": hex(functions[callee]["start"]),
                "section": functions[callee]["section"],
                "kind": kind,
                "call_sites": 0,
                "semantic_fingerprint":
                    functions[callee]["semantic_fingerprint"]
            }
        )

        entry["call_sites"] += 1

    callers = [
        {
            "start_rva": hex(functions[caller]["start"]),
            "section": functions[caller]["section"],
            "call_sites": sites,
            "semantic_fingerprint":
                functions[caller]["semantic_fingerprint"]
        }
        for caller, sites in sorted(f["callers"].items())
    ]

    return {
        # In order of first call site
        "callees": list(callees.values()),
        "callers": callers
    }


def function_anchors(f, an):
    """
    Strings and imports referenced anywhere in a function.
    """

    strings = []
    imports = []

    if f["first_index"] is None:
        return {"strings": strings, "imports": imports}

    body = an.disassembly[f["section"]][
        f["first_index"]:f["end_index"]
    ]

    for ins in body:

        ref = ins["ref"]

        if ref is None:
            continue

        imported = an.image.imports.get(ref)

        if imported:

            entry = {"dll": imported[0], "name": imported[1]}

            if entry not in imports:
                imports.append(entry)

            continue

        if an.function_at(ref) is not None:
            continue

        text = an.image.string_at(ref)

        if text and text[1] not in strings:
            strings.append(text[1])

    return {
        "strings": strings[:16],
        "imports": imports[:16]
    }


def describe_function(f, an, detail=False):
    """
    detail adds the callee / caller lists and the strings and imports
    the function references.
    """

    counts = an.fingerprint_counts

    out = {
        "start_rva": hex(f["start"]),
        "end_rva": hex(f["end"]),
        "size": f["end"] - f["start"],
        "instruction_count": f["instruction_count"],
        "section": f["section"],
        "section_offset": hex(f["section_offset"]),
        "source": f["source"],
        "pdata_flag": f["pdata_flag"],
        "entropy": f["entropy"],
        "code_ratio": f["code_ratio"],
        "semantic_fingerprint": f["semantic_fingerprint"],
        "bytes_fingerprint": f["bytes_fingerprint"],
        #
        # How many functions of the original image share each
        # fingerprint. 1 means it identifies this function alone.
        #
        "semantic_fingerprint_matches":
            counts["semantic"].get(f["semantic_fingerprint"], 0),
        "bytes_fingerprint_matches":
            counts["bytes"].get(f["bytes_fingerprint"], 0),
        "call_sites": len(f["calls"]),
        "callee_count": len({c for c, _kind in f["calls"]}),
        "caller_count": len(f["callers"]),
        "unresolved_calls": f["unresolved_calls"],
        "call_graph_hash": f["call_graph_hash"],
        "call_graph_shape_hash": f["call_graph_shape_hash"],
        "call_graph_hash_matches":
            counts["call_graph"].get(f["call_graph_hash"], 0),
        "call_graph_shape_hash_matches":
            counts["call_graph_shape"].get(
                f["call_graph_shape_hash"], 0
            )
    }

    if detail:
        out.update(describe_call_edges(f, an.functions))
        out.update(function_anchors(f, an))

    return out


###############################################################################
# ARM64 CANONICALIZATION
###############################################################################

PC_RELATIVE_BRANCHES = {"b", "bl", "cbz", "cbnz", "tbz", "tbnz"}

INDIRECT_TRANSFERS = {"blr", "br", "ret"}

#
# Mnemonic prefixes whose first operand is read, not written.
#
NO_WRITE_PREFIXES = (
    "st", "cmp", "cmn", "tst", "ccmp", "ccmn", "prfm", "msr", "nop"
)

LOAD_PAIR_PREFIXES = ("ldp", "ldxp", "ldaxp")

_HEX_RE = re.compile(r"#?-?0x[0-9a-f]+")
_IMM_RE = re.compile(r"#(-?0x[0-9a-f]+|-?[0-9]+)")
_GPR_RE = re.compile(r"\b([wx])([0-9]{1,2})\b")
_FPR_RE = re.compile(r"\b([vqdshb])([0-9]{1,2})\b")
_LEADING_GPR_RE = re.compile(r"\s*[wx]([0-9]{1,2})\b")
_LITERAL_RE = re.compile(r"[a-z][a-z0-9]*, #?0x[0-9a-f]+")
_MEM_LO12_RE = re.compile(
    r"\[x([0-9]{1,2}), #(0x[0-9a-f]+|[0-9]+)\]"
)
_MEM_BASE_RE = re.compile(r"\[x([0-9]{1,2})\]")
_ADD_LO12_RE = re.compile(
    r"([wx][0-9]{1,2}), x([0-9]{1,2}), #(0x[0-9a-f]+|[0-9]+)"
)


def is_pc_relative_branch(mnemonic):

    m = mnemonic.lower()

    return (
        m in PC_RELATIVE_BRANCHES
        or m.startswith("b.")
    )


def is_control_transfer(mnemonic):

    return (
        is_pc_relative_branch(mnemonic)
        or mnemonic.lower() in INDIRECT_TRANSFERS
    )


def extract_branch_target(op_str):
    """
    The target is always the last operand. Taking the first hex number
    returned the bit index for 'tbz w0, #0x1f, #target'.
    """

    matches = re.findall(r"0x([0-9A-Fa-f]+)", op_str)

    if not matches:
        return None

    return int(matches[-1], 16)


def parse_immediate(token):

    if "0x" in token:
        return int(token, 16)

    return int(token)


def extract_immediates(text):

    return [
        parse_immediate(m.group(1))
        for m in _IMM_RE.finditer(text.lower())
    ]


def mask_pc_relative(raw, is_data):
    """
    Zero the PC-relative displacement fields so that the same code at a
    different address produces the same bytes.
    """

    if is_data or len(raw) != 4:
        return raw

    w = int.from_bytes(raw, "little")

    if (w & 0x7C000000) == 0x14000000:
        # B / BL: imm26
        w &= 0xFC000000

    elif (w & 0xFF000010) == 0x54000000:
        # B.cond: imm19
        w &= 0xFF00001F

    elif (w & 0x7E000000) == 0x34000000:
        # CBZ / CBNZ: imm19
        w &= 0xFF00001F

    elif (w & 0x7E000000) == 0x36000000:
        # TBZ / TBNZ: imm14
        w &= 0xFFF8001F

    elif (w & 0x1F000000) == 0x10000000:
        # ADR / ADRP: immlo + immhi
        w &= 0x9F00001F

    elif (w & 0x3B000000) == 0x18000000:
        # LDR (literal): imm19
        w &= 0xFF00001F

    return w.to_bytes(4, "little")


def _kill_written_registers(m, ops, page_regs):
    """
    Drop registers that no longer hold an ADRP page. This is a linear
    approximation; it only has to be deterministic, not exact.
    """

    if not page_regs:
        return

    if m in INDIRECT_TRANSFERS:
        page_regs.clear()
        return

    if (
        m.startswith(NO_WRITE_PREFIXES)
        and not m.startswith(("stx", "stlx"))
    ):
        return

    operands = ops.split(",")

    written = operands[:2] if m.startswith(LOAD_PAIR_PREFIXES) else operands[:1]

    for operand in written:

        match = _LEADING_GPR_RE.match(operand)

        if match:
            page_regs.pop(int(match.group(1)), None)


def _rename_registers(text):
    """
    Number registers by first appearance within this one instruction.

    The numbering used to be shared by a whole section, so any earlier
    code change renumbered everything after it. W and X views of the
    same register share a number. SP, the zero registers, FP (x29) and
    LR (x30) are kept as they are.
    """

    gpr = {}
    fpr = {}

    def rename_gpr(match):

        number = int(match.group(2))

        if number >= 29:
            return match.group(0)

        index = gpr.setdefault(number, len(gpr))

        return f"{match.group(1).upper()}R{index}"

    def rename_fpr(match):

        number = int(match.group(2))

        if number > 31:
            return match.group(0)

        index = fpr.setdefault(number, len(fpr))

        return f"{match.group(1).upper()}F{index}"

    text = _GPR_RE.sub(rename_gpr, text)

    return _FPR_RE.sub(rename_fpr, text)


def analyze_instruction(mnemonic, op_str, page_regs, address=0):
    """
    Returns (canonical, ref).

    canonical is an address-independent text form of the instruction.
    Ordinary immediates are preserved. Only values that depend on where
    code or data sits are replaced:

        TARGET   branch destinations
        #PAGE    ADRP page address
        #ADDR    ADR / literal-load address
        #LO12    low 12 bits added to an ADRP page

    ref is None, or the address the instruction refers to:

        {"target": rva, "kind": ..., "adrp_rva": ...}

        adr         ADR
        literal     PC-relative literal load
        adrp_add    ADD completing an ADRP page
        adrp_mem    memory operand completing an ADRP page

    page_regs maps general registers currently holding an ADRP page to
    (page, RVA of the ADRP); it is carried across the instructions of a
    function.
    """

    m = mnemonic.lower()

    if m == SKIPDATA_MNEMONIC:
        return ("DATA", None)

    ops = op_str.lower()

    text = ops

    ref = None

    if is_pc_relative_branch(m):

        head, _, _ = ops.rpartition(",")

        text = f"{head}, TARGET" if head else "TARGET"

        if m in ("b", "bl"):
            page_regs.clear()

    elif m in ("adr", "adrp"):

        text = _HEX_RE.sub(
            "#PAGE" if m == "adrp" else "#ADDR",
            ops
        )

        target = extract_branch_target(ops)

        match = _LEADING_GPR_RE.match(ops)

        if match:

            number = int(match.group(1))

            page_regs.pop(number, None)

            if m == "adrp" and target is not None:
                page_regs[number] = (target, address)

        if m == "adr" and target is not None:

            ref = {
                "target": target,
                "kind": "adr",
                "adrp_rva": None
            }

    elif (
        m.startswith(("ldr", "prfm"))
        and _LITERAL_RE.fullmatch(ops)
    ):

        text = _HEX_RE.sub("#ADDR", ops)

        target = extract_branch_target(ops)

        if target is not None:

            ref = {
                "target": target,
                "kind": "literal",
                "adrp_rva": None
            }

        _kill_written_registers(m, ops, page_regs)

    else:

        if page_regs:

            match = _MEM_LO12_RE.search(text)

            add_match = (
                _ADD_LO12_RE.fullmatch(text)
                if m == "add"
                else None
            )

            base_match = _MEM_BASE_RE.search(text)

            if match and int(match.group(1)) in page_regs:

                page, adrp_rva = page_regs[int(match.group(1))]

                ref = {
                    "target": page + parse_immediate(match.group(2)),
                    "kind": "adrp_mem",
                    "adrp_rva": adrp_rva,
                    "lo12": True
                }

                text = (
                    text[:match.start()]
                    + f"[x{match.group(1)}, #LO12]"
                    + text[match.end():]
                )

            elif add_match and int(add_match.group(2)) in page_regs:

                page, adrp_rva = page_regs[int(add_match.group(2))]

                ref = {
                    "target":
                        page + parse_immediate(add_match.group(3)),
                    "kind": "adrp_add",
                    "adrp_rva": adrp_rva,
                    "lo12": True
                }

                text = (
                    f"{add_match.group(1)}, "
                    f"x{add_match.group(2)}, #LO12"
                )

            elif base_match and int(base_match.group(1)) in page_regs:

                page, adrp_rva = page_regs[int(base_match.group(1))]

                ref = {
                    "target": page,
                    "kind": "adrp_mem",
                    "adrp_rva": adrp_rva
                }

        _kill_written_registers(m, ops, page_regs)

    canonical = (
        m.upper()
        + " "
        + _rename_registers(text).upper()
    ).strip()

    return (canonical, ref)


def canonicalize_instruction(mnemonic, op_str, page_regs):

    return analyze_instruction(mnemonic, op_str, page_regs)[0]


def disassemble_section(file_data, section_info, function_starts=()):
    """
    function_starts: RVAs where the ADRP tracking state is reset, so a
    function's canonical text never depends on the code before it.
    """

    function_starts = set(function_starts)

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    md.skipdata = True

    data = section_bytes(file_data, section_info)

    base = section_info["virtual_address"]
    raw_offset = section_info["raw_offset"]

    page_regs = {}

    result = []
    decoded_bytes = 0

    progress(
        f"Disassembling "
        f"{section_info['name']} "
        f"size={len(data):,}"
    )

    for address, size, mnemonic, op_str in md.disasm_lite(data, base):

        if address in function_starts:
            page_regs.clear()

        offset = address - base

        raw = data[offset:offset + size]

        is_data = mnemonic == SKIPDATA_MNEMONIC

        if not is_data:
            decoded_bytes += size

        canonical, ref = analyze_instruction(
            mnemonic,
            op_str,
            page_regs,
            address
        )

        result.append({
            "rva": address,
            "file_offset": raw_offset + offset,
            "bytes": raw.hex(),
            "masked": mask_pc_relative(raw, is_data).hex(),
            "mnemonic": mnemonic,
            "op_str": op_str,
            "canonical": canonical,
            # Address this instruction refers to, if any
            "ref": ref["target"] if ref else None,
            "ref_info": ref
        })

    progress(
        f"{section_info['name']} "
        f"decoded "
        f"{decoded_bytes:,}/{len(data):,} bytes, "
        f"{len(result):,} items"
    )

    return result


###############################################################################
# INSTRUCTION PATCHES
###############################################################################

def context_signatures(an, name, idx):
    """
    PG-19. The same instruction described by windows of several sizes,
    each as canonical text and as masked bytes, with the number of
    places in the original image that match.

    A small unique window survives changes further away; the one-sided
    fingerprints survive a change on the other side.
    """

    center = an.disassembly[name][idx]

    signatures = []

    for radius in CONTEXT_RADII:

        text_before, text_after = an.code.window(
            name, idx, radius, "canonical"
        )

        bytes_before, bytes_after = an.code.window(
            name, idx, radius, "masked"
        )

        text_counts = an.code.count_windows(
            name, idx, radius, "canonical"
        )

        bytes_counts = an.code.count_windows(
            name, idx, radius, "masked"
        )

        signatures.append({

            "radius":
                radius,

            "text_fingerprint":
                fingerprint(
                    text_before + [center["canonical"]] + text_after
                ),

            "before_fingerprint":
                fingerprint(text_before + [center["canonical"]]),

            "after_fingerprint":
                fingerprint([center["canonical"]] + text_after),

            "bytes_fingerprint":
                fingerprint(
                    bytes_before + [center["masked"]] + bytes_after
                ),

            "text_matches":
                text_counts["both"],

            "before_matches":
                text_counts["before"],

            "after_matches":
                text_counts["after"],

            "bytes_matches":
                bytes_counts["both"]
        })

    return signatures


def smallest_unique_radius(signatures, field):

    for signature in signatures:

        if signature[field] == 1:
            return signature["radius"]

    return None


def branch_signature(an, name, j, distance):
    """
    PG-22. Where a nearby branch goes, described without addresses.
    """

    ins = an.disassembly[name][j]

    target = extract_branch_target(ins["op_str"])

    signature = {
        "distance": distance,
        "mnemonic": ins["mnemonic"]
    }

    if target is None:
        signature["kind"] = "unknown"
        return signature

    callee = an.function_at(target)

    caller = ins.get("function")

    if ins["mnemonic"] == "bl":
        kind = "call"
    elif (
        callee is not None
        and callee["index"] != caller
        and target == callee["start"]
    ):
        kind = "tail_call"
    else:
        kind = "local"

    signature["kind"] = kind

    if kind == "local":

        signature["direction"] = (
            "forward" if target > ins["rva"] else "backward"
        )

    elif callee is not None:

        signature["callee_semantic_fingerprint"] = (
            callee["semantic_fingerprint"]
        )

        signature["callee_fingerprint_unique"] = (
            an.function_is_unique(callee)
        )

    location = an.code.by_rva.get(target)

    if location is not None:

        tname, ti = location

        signature["target_fingerprint"] = fingerprint([
            x["canonical"]
            for x in an.disassembly[tname][
                ti:ti + BRANCH_TARGET_SIGNATURE_LENGTH
            ]
        ])

    return signature


def nearby_anchors(an, name, idx):
    """
    PG-20, PG-21, PG-22. Things near an instruction, inside its
    function, that keep their identity across builds:

        string_refs               strings the code takes the address of
        import_refs               imported functions it calls or reads
        relocation_refs           relocated pointers it reads, and what
                                  they point to
        branch_target_signatures  where nearby branches go

    distance is in instructions, negative before the patch.
    """

    instructions = an.disassembly[name]

    lo, hi = an.code.bounds(name, idx)

    strings = []
    imports = []
    relocations = []
    branches = []

    for j in range(
        max(lo, idx - ANCHOR_RADIUS),
        min(hi, idx + ANCHOR_RADIUS + 1)
    ):

        ins = instructions[j]

        distance = j - idx

        ref = ins["ref"]

        if ref is not None:

            imported = an.image.imports.get(ref)

            if imported:

                imports.append({
                    "distance": distance,
                    "dll": imported[0],
                    "name": imported[1]
                })

            else:

                if an.function_at(ref) is None:

                    text = an.image.string_at(ref)

                    if text:

                        location = an.image.locate(ref)

                        strings.append({
                            "distance": distance,
                            "encoding": text[0],
                            "string": text[1],
                            "section": location["section"],
                            "section_offset":
                                location["section_offset"]
                        })

                if ref in an.image.reloc_set:

                    location = an.image.locate(ref)

                    relocations.append({
                        "distance": distance,
                        "section": location["section"],
                        "section_offset": location["section_offset"],
                        "points_to": an.describe_address(
                            an.image.pointer_at(ref)
                        )
                    })

        if (
            j != idx
            and abs(distance) <= ARM64_CONTEXT
            and is_pc_relative_branch(ins["mnemonic"])
        ):
            branches.append(
                branch_signature(an, name, j, distance)
            )

    def nearest(items):
        return sorted(
            items,
            key=lambda x: (abs(x["distance"]), x["distance"])
        )[:ANCHOR_LIMIT]

    return {
        "string_refs": nearest(strings),
        "import_refs": nearest(imports),
        "relocation_refs": nearest(relocations),
        "branch_target_signatures": nearest(branches)
    }


def function_strings(an, name, idx):
    """
    [(instruction index, text)] of the strings whose address the
    function around instruction idx takes, in code order.
    """

    instructions = an.disassembly[name]

    lo, hi = an.code.bounds(name, idx)

    found = []

    for j in range(lo, hi):

        ref = instructions[j]["ref"]

        if (
            ref is None
            or ref in an.image.imports
            or an.function_at(ref) is not None
        ):
            continue

        text = an.image.string_at(ref)

        if text:

            found.append((j, text[1]))

            continue

        #
        # Shorter than string_at accepts ("BIG"): still a landmark
        # when it is a terminated run of letters and digits
        #

        offset = an.image.offset_of(ref)

        if offset is not None:

            short = _SHORT_STRING_RE.match(
                an.image.data[offset:offset + 4]
            )

            if short:
                found.append((j, short.group(1).decode("ascii")))

    return found


def instruction_shape(canonical):
    """
    Canonical instruction text with every immediate and displacement
    blanked: what stays the same when a stack slot, a field offset or
    a message number moves from build to build.
    """

    return _SHAPE_RE.sub("#I", canonical)


def shape_hash(canonical):

    return hashlib.sha1(
        instruction_shape(canonical).encode("utf-8")
    ).hexdigest()[:SHAPE_DIGITS]


def block_alignment(an, name, idx, count):
    """
    The shapes of the instructions around a block, nearest first,
    inside its function, as one string of SHAPE_DIGITS digits per
    instruction. Among places of a changed function that hold
    the same instructions, the one whose neighbours agree furthest is
    the block's.
    """

    instructions = an.disassembly[name]

    lo, hi = an.code.bounds(name, idx)

    return {
        "before": "".join(
            shape_hash(instructions[j]["canonical"])
            for j in range(
                idx - 1,
                max(lo, idx - ALIGNMENT_REACH) - 1,
                -1,
            )
        ),
        "after": "".join(
            shape_hash(instructions[j]["canonical"])
            for j in range(
                idx + count,
                min(hi, idx + count + ALIGNMENT_REACH),
            )
        ),
    }


def field_access(raw_hex):
    """
    (size, displacement) of a load or store that reaches a structure
    field: an unsigned scaled offset from a register other than SP.
    None for anything else.
    """

    if len(raw_hex) != 8:
        return None

    w = int.from_bytes(bytes.fromhex(raw_hex), "little")

    if (
        (w & 0x3B000000) != 0x39000000
        or (w >> 26) & 1
        or (w >> 5) & 31 == 31
    ):
        return None

    size = w >> 30

    return size, ((w >> 10) & 0xFFF) << size


def field_uses(an):
    """
    {(size, displacement): [(section, index)]} of every instruction of
    the image that reaches a structure field, in code order.
    """

    index = getattr(an, "_field_uses", None)

    if index is None:

        index = collections.defaultdict(list)

        for name, instructions in an.disassembly.items():

            for i, ins in enumerate(instructions):

                access = field_access(ins["bytes"])

                # Not the low part of an address formed with ADRP
                if (
                    access is not None
                    and access[1]
                    and "#LO12" not in ins["canonical"]
                ):
                    index[access].append((name, i))

        an._field_uses = index

    return index


def describe_fields(an, block, name, first_index):
    """
    For every patched instruction of a block that reaches a structure
    field: where else the original image reaches the same field
    (field). The offset of a field moves when the structure changes
    from build to build; patch_apply reads its offset in another build
    from the instructions recorded here.

    same_as_original: the instruction it replaces reaches that field.
    in_block: other original instructions of the block that do.
    witnesses: instructions elsewhere in the image that do, each with
    the neighbourhood that finds it again (see block_alignment).
    """

    instructions = block["instructions"]

    count = len(instructions)

    for k, ins in enumerate(instructions):

        access = field_access(ins.get("patched_bytes") or "")

        if (
            access is None
            or not access[1]
            or "#LO12" in ins["canonical_patched"]
        ):
            continue

        uses = [
            (section, i)
            for section, i in field_uses(an)[access]
            if not (
                section == name
                and first_index <= i < first_index + count
            )
            and an.function_at(an.disassembly[section][i]["rva"])
            is not None
        ]

        step = max(1, len(uses) // FIELD_WITNESSES)

        witnesses = []

        for section, i in uses[::step][:FIELD_WITNESSES]:

            other = an.disassembly[section][i]

            witnesses.append({
                "rva": hex(other["rva"]),
                "canonical": other["canonical"],
                "function_start_rva": hex(
                    an.function_at(other["rva"])["start"]
                ),
                "alignment": block_alignment(an, section, i, 1),
            })

        ins["field"] = {
            "displacement": hex(access[1]),
            "size": access[0],
            "same_as_original":
                field_access(ins["original_bytes"]) == access,
            "in_block": [
                j
                for j, other in enumerate(instructions)
                if j != k
                and field_access(other["original_bytes"]) == access
            ],
            "uses": len(uses),
            "witnesses": witnesses,
        }

        #
        # The same instruction as the one it replaces, on another
        # field of the same structure: that field's offset
        #

        replaced = field_access(ins["original_bytes"])

        if (
            replaced is not None
            and replaced[0] == access[0]
            and replaced[1] != access[1]
            and int.from_bytes(
                bytes.fromhex(ins["original_bytes"]), "little"
            ) & 0xFFC003FF
            == int.from_bytes(
                bytes.fromhex(ins["patched_bytes"]), "little"
            ) & 0xFFC003FF
        ):
            ins["field"]["replaces_displacement"] = hex(replaced[1])


def string_order(an, name, idx, count):
    """
    Where a block lies among the strings its function refers to: the
    strings referred to only before it and only after it, nearest
    first. Unlike a distance, this order survives code being added to
    or removed from the function, and tells apart places that repeat
    the same instructions.
    """

    before = []
    after = []

    for j, text in function_strings(an, name, idx):

        if j < idx:
            before.append(text)

        elif j >= idx + count:
            after.append(text)

    def one_sided(texts, others):

        kept = []

        for text in texts:

            if text not in others and text not in kept:
                kept.append(text)

        return kept[:STRING_ORDER_LIMIT]

    return {
        "before": one_sided(before[::-1], set(after)),
        "after": one_sided(after, set(before)),
    }


def calculate_immediate_delta(old_values, new_values):

    if len(old_values) != len(new_values):
        return []

    return [
        b - a
        for a, b in zip(old_values, new_values)
    ]


def block_match_hints(block, an):
    """
    PG-25. Ways to find this block in another build, strongest first.
    Each entry says whether it identifies a single place in the
    original image.
    """

    first = block["instructions"][0]

    hints = []

    function = block["function"]

    if function is not None:

        hints.append({
            "method": "function_fingerprint",
            "semantic_fingerprint": function["semantic_fingerprint"],
            "bytes_fingerprint": function["bytes_fingerprint"],
            "function_offset": first["function"]["offset"],
            "unique": function["semantic_fingerprint_matches"] == 1
        })

    radius = block["strength"]["smallest_unique_radius"]

    if radius is not None:

        hints.append({
            "method": "context",
            "radius": radius,
            "kind": "text",
            "unique": True
        })

    for side in ("before", "after"):

        for signature in first["context_signatures"]:

            if signature[f"{side}_matches"] == 1:

                hints.append({
                    "method": "context",
                    "radius": signature["radius"],
                    "kind": side,
                    "fingerprint": signature[f"{side}_fingerprint"],
                    "unique": True
                })

                break

    if function is not None and function["call_graph_hash"]:

        hints.append({
            "method": "call_graph",
            "call_graph_hash": function["call_graph_hash"],
            "function_offset": first["function"]["offset"],
            "unique": function["call_graph_hash_matches"] == 1
        })

    strings = [
        {"string": x["string"], "distance": x["distance"]}
        for x in first["string_refs"]
    ]

    if strings:

        hints.append({
            "method": "string_anchor",
            "strings": strings
        })

    imports = [
        {
            "dll": x["dll"],
            "name": x["name"],
            "distance": x["distance"]
        }
        for x in first["import_refs"]
    ]

    if imports:

        hints.append({
            "method": "import_anchor",
            "imports": imports
        })

    if function is not None:

        #
        # Soft hint only: where in the function the block sits
        #
        hints.append({
            "method": "function_relative_position",
            "position": round(
                int(first["function"]["offset"], 16)
                / max(function["size"], 1),
                4
            )
        })

    return hints


def finalize_block(block, an):

    instructions = block["instructions"]

    name = block["section"]

    first_index = block.pop("_first_index")

    count = len(instructions)

    block["end_rva"] = hex(block["end_rva"])

    block["instruction_count"] = count

    block["block_fingerprint"] = fingerprint(
        [ins["canonical_original"] for ins in instructions]
    )

    #
    # Relocation-tolerant: PC-relative fields are masked.
    #
    block["block_bytes_fingerprint"] = fingerprint(
        [ins["original_masked_bytes"] for ins in instructions]
    )

    #
    # Exact bytes, only valid at the original address.
    #
    block["block_raw_bytes_fingerprint"] = fingerprint(
        [ins["original_bytes"] for ins in instructions]
    )

    semantic_signature = [
        f"{ins['canonical_original']}->{ins['canonical_patched']}"
        for ins in instructions
    ]

    block["semantic_patch_fingerprint"] = fingerprint(
        semantic_signature
    )

    block["semantic_signature"] = semantic_signature

    block["spans_functions"] = len({
        (ins["function"] or {}).get("start_rva")
        for ins in instructions
    }) > 1

    #
    # PG-16, PG-17: how well the block and its context pin down a
    # single place in the original image
    #

    block_text_matches = an.code.count_sequence(
        name, first_index, count, "canonical"
    )

    block_bytes_matches = an.code.count_sequence(
        name, first_index, count, "masked"
    )

    radii = [
        ins["context_uniqueness"]["smallest_unique_radius"]["text"]
        for ins in instructions
    ]

    block["strength"] = {

        "instruction_count":
            count,

        "block_text_matches":
            block_text_matches,

        "block_bytes_matches":
            block_bytes_matches,

        # Worst instruction of the block at the full context radius
        "context_text_matches":
            max(
                ins["context_uniqueness"]["text_matches"]
                for ins in instructions
            ),

        "context_bytes_matches":
            max(
                ins["context_uniqueness"]["bytes_matches"]
                for ins in instructions
            ),

        # Smallest radius at which the first instruction is unique
        "smallest_unique_radius":
            radii[0],

        "function_fingerprint_unique":
            block["function"] is not None
            and block["function"]["semantic_fingerprint_matches"] == 1,

        "string_anchors":
            len(instructions[0]["string_refs"]),

        "import_anchors":
            len(instructions[0]["import_refs"]),

        "relocation_anchors":
            len(instructions[0]["relocation_refs"]),

        "branch_anchors":
            len(instructions[0]["branch_target_signatures"])
    }

    block["uniqueness"] = {
        "block_score": uniqueness_score(block_text_matches),
        "context_score": uniqueness_score(
            block["strength"]["context_text_matches"]
        )
    }

    #
    # PG-23, PG-24: identifiers that do not contain an address
    #

    before, _ = an.code.window(
        name, first_index, BLOCK_ID_RADIUS, "canonical"
    )

    _, after = an.code.window(
        name, first_index + count - 1, BLOCK_ID_RADIUS, "canonical"
    )

    block["semantic_block_id"] = "blk-" + fingerprint(
        before
        + ["|"]
        + [ins["canonical_original"] for ins in instructions]
        + ["|"]
        + after
    )

    block["semantic_patch_id"] = "pat-" + fingerprint(
        [block["semantic_block_id"]] + semantic_signature
    )

    block["match_hints"] = block_match_hints(block, an)

    block["function_occurrence"] = block_occurrence(block, an)

    block["string_order"] = string_order(an, name, first_index, count)

    block["alignment"] = block_alignment(an, name, first_index, count)

    describe_fields(an, block, name, first_index)

    #
    # A data word among the code (a constant behind a function) has
    # no text and often no function of its own: the functions that
    # load it
    #

    for ins in instructions:

        if ins["canonical_original"] == "DATA":

            ins["loaded_by"] = an.referencing_functions(
                int(ins["rva"], 16)
            )

    #
    # A patched instruction that is one of the block's original
    # instructions at another position was moved, not written. In
    # another build it has to be taken from that build (a global's
    # offset in it may differ).
    #

    instructions = block["instructions"]

    for position, ins in enumerate(instructions):

        ins["moved_from"] = None

        if ins.get("patched_reference") is not None:
            continue

        for source, other in enumerate(instructions):

            if (
                source != position
                and other["original_bytes"] == ins["patched_bytes"]
                and other["original_masked_bytes"]
                == other["original_bytes"]
            ):
                ins["moved_from"] = source
                break

    return block


def block_occurrence(block, an):
    """
    Which occurrence of the block's instruction sequence, within its
    function, the block is: {"index", "count"}. Lets a block be found
    in a function whose other parts changed.
    """

    f = an.function_at(int(block["start_rva"], 16))

    if f is None or f["first_index"] is None:
        return None

    body = an.disassembly[f["section"]][f["first_index"]:f["end_index"]]

    canon = [
        ins["canonical_original"]
        for ins in block["instructions"]
    ]

    texts = [ins["canonical"] for ins in body]

    positions = [
        body[i]["rva"]
        for i in range(len(texts) - len(canon) + 1)
        if texts[i:i + len(canon)] == canon
    ]

    start = int(block["start_rva"], 16)

    if start not in positions:
        return None

    return {
        "index": positions.index(start),
        "count": len(positions)
    }


def describe_patched_reference(an, modified_pe, modified, m, branch_target):
    """
    The address a patched instruction depends on: a branch target, or
    the address formed by an ADRP and the instructions using its page.
    None for instructions that do not depend on their position, and
    for targets inside sections the patch adds (those are handled by
    patch_target_section).
    """

    def describe(rva):

        name, offset = rva_to_section_offset(modified_pe, rva)

        if name is None:
            return None

        if name not in an.image.sections:

            # Inside a section the patch adds
            return {
                "rva": hex(rva),
                "section": name,
                "section_offset": hex(offset),
                "internal": True
            }

        out = an.describe_address(rva)

        if out.get("kind") == "data":
            out["referenced_by"] = an.referencing_functions(rva)
            out["anchor"] = code_reference_association(an, rva)

        return out

    if branch_target is not None:

        target = describe(branch_target)

        return {"kind": "branch", "target": target} if target else None

    info = m.get("ref_info")

    if info is not None:

        target = describe(info["target"])

        if target is None:
            return None

        return {
            "kind": info["kind"],
            "lo12": bool(info.get("lo12")),
            "target": target
        }

    if m["mnemonic"] == "adrp":

        # The address is completed by the instructions that use the
        # page register
        uses = [
            other["ref_info"]["target"]
            for other in modified
            if other.get("ref_info")
            and other["ref_info"].get("adrp_rva") == m["rva"]
        ]

        page = extract_branch_target(m["op_str"])

        address = uses[0] if uses else page

        if address is None:
            return None

        target = describe(address)

        if target is None:
            return None

        return {
            "kind": "adrp",
            "pages": sorted({hex(u & ~0xFFF) for u in uses}),
            "target": target
        }

    return None


def generate_instruction_patches(
    modified,
    name,
    modified_pe,
    an
):
    """
    Diff the modified disassembly of one section against the original
    one held by an, instruction by instruction at equal RVAs.
    """

    original = an.disassembly[name]

    section_base = an.image.sections[name]["virtual_address"]

    mod_by_rva = {
        x["rva"]: x
        for x in modified
    }

    patches = []

    current = None

    def describe(idx, o, m):
        """
        One instruction of the original and what the modified file has
        in its place, with everything needed to find it again.
        """

        rva = o["rva"]

        #
        # Context, bounded by the enclosing function
        #

        text_before, text_after = an.code.window(
            name, idx, ARM64_CONTEXT, "canonical"
        )

        bytes_before, bytes_after = an.code.window(
            name, idx, ARM64_CONTEXT, "bytes"
        )

        masked_before, masked_after = an.code.window(
            name, idx, ARM64_CONTEXT, "masked"
        )

        signatures = context_signatures(an, name, idx)

        full = signatures[-1]

        anchors = nearby_anchors(an, name, idx)

        patch_target_rva = None
        patch_target_section = None
        patch_target_offset = None

        if is_pc_relative_branch(m["mnemonic"]):

            patch_target_rva = extract_branch_target(m["op_str"])

        if patch_target_rva is not None:

            (
                patch_target_section,
                patch_target_offset
            ) = rva_to_section_offset(
                modified_pe,
                patch_target_rva
            )

        original_immediates = []
        patched_immediates = []

        if not is_control_transfer(o["mnemonic"]):
            original_immediates = extract_immediates(o["op_str"])

        if not is_control_transfer(m["mnemonic"]):
            patched_immediates = extract_immediates(m["op_str"])

        function = None

        if o.get("function") is not None:
            function = an.functions[o["function"]]

        instruction = {

            "rva":
                hex(rva),

            # PG-14
            "section_offset":
                hex(rva - section_base),

            #
            # Enclosing function and position inside it. The offset
            # stays valid when the function moves as a whole.
            #
            "function":
                {
                    "start_rva":
                        hex(function["start"]),
                    "offset":
                        hex(rva - function["start"]),
                    "instruction_index":
                        (rva - function["start"]) // 4
                }
                if function is not None
                else None,

            "file_offset":
                o["file_offset"],

            "original_bytes":
                o["bytes"],

            "patched_bytes":
                m["bytes"],

            "original_masked_bytes":
                o["masked"],

            "original":
                f"{o['mnemonic']} {o['op_str']}",

            "patched":
                f"{m['mnemonic']} {m['op_str']}",

            "patch_target_rva":
                hex(patch_target_rva)
                if patch_target_rva is not None
                else None,

            # What the patched instruction refers to, described so
            # that it can be re-pointed in another build
            "patched_reference":
                describe_patched_reference(
                    an, modified_pe, modified, m, patch_target_rva
                ),

            "patch_target_section":
                patch_target_section,

            "patch_target_offset":
                hex(patch_target_offset)
                if patch_target_offset is not None
                else None,

            "context_fingerprint":
                full["text_fingerprint"],

            "context_bytes_fingerprint":
                full["bytes_fingerprint"],

            "context_raw_bytes_fingerprint":
                fingerprint(
                    bytes_before + [o["bytes"]] + bytes_after
                ),

            # PG-18
            "context_uniqueness":
                {
                    "text_matches":
                        full["text_matches"],
                    "bytes_matches":
                        full["bytes_matches"],
                    "score":
                        uniqueness_score(full["text_matches"]),
                    "smallest_unique_radius":
                        {
                            "text": smallest_unique_radius(
                                signatures, "text_matches"
                            ),
                            "bytes": smallest_unique_radius(
                                signatures, "bytes_matches"
                            )
                        }
                },

            # PG-19
            "context_signatures":
                signatures,

            "instruction_context_before":
                text_before,

            "instruction_context_after":
                text_after,

            "instruction_bytes_before":
                bytes_before,

            "instruction_bytes_after":
                bytes_after,

            "instruction_masked_bytes_before":
                masked_before,

            "instruction_masked_bytes_after":
                masked_after,

            # PG-20
            "string_refs":
                anchors["string_refs"],

            "import_refs":
                anchors["import_refs"],

            # PG-21
            "relocation_refs":
                anchors["relocation_refs"],

            # PG-22
            "branch_target_signatures":
                anchors["branch_target_signatures"],

            "canonical_original":
                o["canonical"],

            "canonical_patched":
                m["canonical"],

            "original_immediates":
                original_immediates,

            "patched_immediates":
                patched_immediates,

            "immediate_delta":
                calculate_immediate_delta(
                    original_immediates,
                    patched_immediates
                )
        }

        return instruction, function

    # table RVA -> (table, changed entry indexes)
    table_changes = {}

    for idx, o in enumerate(original):

        rva = o["rva"]

        m = mod_by_rva.get(rva)

        if m is None or o["bytes"] == m["bytes"]:
            continue

        #
        # Bytes of a switch statement's jump table are distances to
        # the code of its cases, not instructions: described as
        # entries of the table (below)
        #

        if an.jump_tables:

            differing = [
                rva + k
                for k, (x, y) in enumerate(
                    zip(bytes.fromhex(o["bytes"]), bytes.fromhex(m["bytes"]))
                )
                if x != y
            ]

            tables = [an.jump_table_at(address) for address in differing]

            if None not in tables and all(
                t is tables[0] for t in tables
            ):

                table = tables[0]

                table_changes.setdefault(
                    table["table_rva"], (table, set())
                )[1].update(
                    (address - table["table_rva"]) // table["entry_size"]
                    for address in differing
                )

                continue

        instruction, function = describe(idx, o, m)

        #
        # Merge consecutive instructions
        #
        if (
            current
            and rva == current["end_rva"] + 4
        ):

            current["end_rva"] = rva

            current["instructions"].append(instruction)

        else:

            if current:
                patches.append(finalize_block(current, an))

            current = {
                "kind": "arm64_instruction_block",
                "section": name,
                "start_rva": hex(rva),
                "end_rva": rva,
                # PG-14
                "section_offset": hex(rva - section_base),
                "instruction_count": 1,
                #
                # Function enclosing the first instruction
                #
                "function":
                    describe_function(function, an)
                    if function is not None
                    else None,
                "instructions": [instruction],
                "_first_index": idx
            }

    if current:
        patches.append(finalize_block(current, an))

    for table_rva in sorted(table_changes):

        table, indexes = table_changes[table_rva]

        patches.append(
            describe_jump_table_patch(
                an, name, table, sorted(indexes), mod_by_rva, describe
            )
        )

    return patches


def describe_jump_table_patch(an, name, table, indexes, mod_by_rva, describe):
    """
    A patch of entries of a switch statement's jump table.

    What is recorded is what the change means: which cases go
    elsewhere, and which other cases already go there (or that it is
    where the default goes). The switch is identified by its dispatch
    code, described like an instruction block that is not changed.
    """

    original = an.disassembly[name]

    size = table["entry_size"]

    def stored(rva):
        """
        The entry at rva in the modified file.
        """

        raw = b""

        for address in range(rva, rva + size):

            word = mod_by_rva[address & ~3]

            raw += bytes.fromhex(word["bytes"])[address & 3:][:1]

        return int.from_bytes(raw, "little")

    def leads_to(value):

        if table["signed"] and value & (1 << (8 * size - 1)):
            value -= 1 << (8 * size)

        return table["base_rva"] + 4 * value

    patched_values = [
        stored(table["table_rva"] + i * size)
        for i in range(table["count"])
    ]

    patched_targets = [leads_to(value) for value in patched_values]

    default = table["default_rva"]

    entries = []

    for i in indexes:

        rva = table["table_rva"] + i * size

        entries.append({

            "index":
                i,

            # The value of the switch expression, when the dispatch
            # shows the lowest case
            "case":
                table["bias"] + i
                if table["bias"] is not None
                else None,

            "rva":
                hex(rva),

            "file_offset":
                an.image.offset_of(rva),

            "original":
                table["values"][i].to_bytes(size, "little").hex(),

            "patched":
                patched_values[i].to_bytes(size, "little").hex(),

            "original_target":
                hex(table["targets"][i]),

            "patched_target":
                hex(patched_targets[i]),

            # Entries of the original table that lead where this one
            # leads now
            "same_as":
                [
                    j
                    for j, target in enumerate(table["targets"])
                    if target == patched_targets[i]
                ],

            "to_default":
                patched_targets[i] == default
        })

    #
    # The dispatch, as a block that is found again like any other
    #

    first_index = an.code.by_rva[table["dispatch_rva"]][1]

    block = None

    for idx in range(first_index, first_index + table["length"]):

        o = original[idx]

        instruction, function = describe(idx, o, mod_by_rva.get(o["rva"], o))

        if block is None:

            block = {
                "kind": "arm64_instruction_block",
                "section": name,
                "start_rva": hex(o["rva"]),
                "end_rva": o["rva"],
                "section_offset": hex(
                    o["rva"] - an.image.sections[name]["virtual_address"]
                ),
                "instruction_count": 1,
                "function":
                    describe_function(function, an)
                    if function is not None
                    else None,
                "instructions": [instruction],
                "_first_index": idx
            }

        else:

            block["end_rva"] = o["rva"]

            block["instructions"].append(instruction)

    block = finalize_block(block, an)

    classes, to_default = jumptable.partition(table["targets"], default)

    patched_classes, patched_to_default = jumptable.partition(
        patched_targets, default
    )

    return {

        "kind":
            "arm64_jump_table",

        "section":
            name,

        "rva":
            hex(table["table_rva"]),

        "file_offset":
            an.image.offset_of(table["table_rva"]),

        "entry_size":
            size,

        "signed":
            table["signed"],

        "count":
            table["count"],

        "bias":
            table["bias"],

        # Distance from the table to the address the entries count
        # from (0: the table itself)
        "base_offset":
            table["base_rva"] - table["table_rva"],

        # For each entry the first entry that leads to the same code,
        # and the entries that lead where the default does: before and
        # after the patch
        "partition":
            classes,

        "default_entries":
            [i for i, flag in enumerate(to_default) if flag],

        "patched_partition":
            patched_classes,

        "patched_default_entries":
            [i for i, flag in enumerate(patched_to_default) if flag],

        "entries":
            entries,

        "dispatch":
            block,

        "semantic_patch_id":
            "jt-" + fingerprint(
                [block["semantic_block_id"]]
                + [
                    f"{e['index']}:{e['same_as']}:{e['to_default']}"
                    for e in entries
                ]
            )
    }


###############################################################################
# DATA PATCHES
###############################################################################

def describe_external_target(an, mod_image, new_section_names, rva):
    """
    An address of the modified image: relative to an added section, or
    described so that it can be found again in another build.
    """

    s = mod_image.section_of(rva)

    if s is not None and s["name"] in new_section_names:

        out = mod_image.locate(rva)
        out["internal"] = True

        return out

    out = an.describe_address(rva)

    out["internal"] = False

    if out.get("kind") == "data":

        out["referenced_by"] = an.referencing_functions(rva)

        out["anchor"] = code_reference_association(an, rva)

    return out


def enclosing_object(an, section, rva, reach=0x1000):
    """
    The data object a patch lies in: the nearest address at or before
    it that a pointer or an instruction refers to. In a build where
    the object's contents differ, the patch can still be found as
    "that offset of that object".
    """

    start = None

    for targets in (an.pointer_targets, an.code_ref_targets):

        found = nearest_at_or_before(targets, rva, reach)

        if found is not None and (start is None or found > start):
            start = found

    if start is None or start < section["virtual_address"]:
        return None

    return {
        "start_rva": hex(start),
        "offset": rva - start
    }


def describe_pointer_change(an, mod_image, new_section_names, rva):
    """
    What a pointer slot held before and after. An end that is not a
    relocated pointer is None: the slot then holds plain bytes.
    """

    result = {"original": None, "patched": None}

    if rva in an.image.reloc_set:

        result["original"] = describe_external_target(
            an, an.image, (), an.image.pointer_at(rva)
        )

    if rva in mod_image.reloc_set:

        result["patched"] = describe_external_target(
            an, mod_image, new_section_names, mod_image.pointer_at(rva)
        )

    return result


def looks_like_rva(v):
    return 0x1000 <= v <= 0x400000


def decode_string(data):

    for enc in ["utf-16le", "utf-8", "ascii"]:

        try:

            txt = data.decode(enc).rstrip("\0")

            if len(txt) >= 4:
                return txt

        except Exception:
            pass

    return None


def classify_data_patch(old, new):

    if len(old) == len(new):

        if len(old) == 1:
            return "byte"

        if len(old) == 2:
            return "u16"

        if len(old) == 4:

            o = int.from_bytes(old, "little")
            n = int.from_bytes(new, "little")

            if looks_like_rva(o) and looks_like_rva(n):
                return "rva"

            return "u32"

        if len(old) == 8:
            return "u64"

    if decode_string(old) or decode_string(new):
        return "string"

    return "binary"


def generate_data_patches(
    original,
    modified,
    name,
    section_file_offset,
    pointer_slots=()
):
    """
    pointer_slots: section offsets of 64-bit pointers relocated by the
    loader in either file. A changed pointer becomes a patch of its
    own covering the whole slot, so that it can be re-pointed in
    another build instead of being copied as bytes.
    """

    patches = []

    if original == modified:
        return patches

    length = min(len(original), len(modified))

    #
    # Offset -> start of the changed pointer slot it belongs to
    #

    slot_of = {}

    # Bytes of unchanged pointers. Their value depends on the build,
    # so no patch may carry them as "original" bytes.
    barrier = set()

    for slot in pointer_slots:

        if slot + 8 > length:
            continue

        if original[slot:slot + 8] != modified[slot:slot + 8]:

            for i in range(slot, slot + 8):
                slot_of.setdefault(i, slot)

        else:

            barrier.update(range(slot, slot + 8))

    pos = 0

    while pos < length:

        if pos in slot_of:

            start = slot_of[pos]

            end = start + 8

            # Overlapping slots (not seen in practice) merge
            while end in slot_of and slot_of[end] < end:
                end = slot_of[end] + 8

            pos = end

            is_pointer = True

        elif original[pos] == modified[pos]:

            pos += 1
            continue

        else:

            start = pos

            last_diff = pos

            pos += 1

            while (
                pos < length
                and pos not in slot_of
                and pos not in barrier
            ):

                if original[pos] != modified[pos]:
                    last_diff = pos

                elif pos - last_diff > DATA_MERGE_GAP:
                    break

                pos += 1

            end = last_diff + 1

            is_pointer = False

        old = original[start:end]
        new = modified[start:end]

        patch = {
            "kind": "data",
            "source": "binary_scan",
            "section": name,
            "file_offset": section_file_offset + start,
            "changed_byte_count": len(old),
            "original": old.hex(),
            "patched": new.hex()
        }

        s1 = decode_string(old)
        s2 = decode_string(new)

        if s1 or s2:
            patch["display_original"] = s1
            patch["display_patched"] = s2

        changed_offsets = [
            i
            for i, (a, b) in enumerate(zip(old, new))
            if a != b
        ]

        patch["changed_offsets"] = changed_offsets

        patch["actual_changed_byte_count"] = len(changed_offsets)

        patch["classification"] = classify_data_patch(old, new)

        if is_pointer and end - start == 8:
            patch["classification"] = "pointer"

        context_start = max(0, start - DATA_CONTEXT)
        context_end = min(length, end + DATA_CONTEXT)

        patch["context_before"] = original[context_start:start].hex()

        patch["context_after"] = original[end:context_end].hex()

        patches.append(patch)

    return patches


def count_occurrences(haystack, before, middle, after):
    """
    Number of positions (overlapping ones included) where
    before + middle + after occurs. middle is either the exact bytes or
    a length, meaning "any bytes of that length". Capped at MATCH_CAP.
    """

    if isinstance(middle, int):
        middle_pattern = b"(?s:.{%d})" % middle
    else:
        middle_pattern = re.escape(middle)

    body = re.escape(before) + middle_pattern + re.escape(after)

    if before:

        #
        # Consume one literal byte and look ahead for the rest: the
        # scan stays fast and overlapping matches are all counted.
        #
        pattern = (
            re.escape(before[:1])
            + b"(?="
            + re.escape(before[1:])
            + middle_pattern
            + re.escape(after)
            + b")"
        )

    else:

        pattern = b"(?=" + body + b")"

    count = sum(
        1
        for _ in itertools.islice(
            re.finditer(pattern, haystack),
            MATCH_CAP
        )
    )

    return count


def nearest_at_or_before(sorted_values, value, reach):

    i = bisect.bisect_right(sorted_values, value) - 1

    if i >= 0 and value - sorted_values[i] <= reach:
        return sorted_values[i]

    return None


def string_association(image, name, start, end):
    """
    PG-31. Strings around a data patch, by offset inside the section.
    delta is always measured from the start of the patch.
    """

    strings = image.strings_in_section(name)

    offsets = [s[0] for s in strings]

    def describe(entry):
        return {
            "string": entry[3],
            "encoding": entry[2],
            "delta": entry[0] - start
        }

    result = {
        "inside_string": None,
        "preceding_string": None,
        "following_string": None
    }

    i = bisect.bisect_right(offsets, start) - 1

    if i >= 0:

        entry = strings[i]

        if entry[0] + entry[1] > start:
            result["inside_string"] = describe(entry)

        elif start - (entry[0] + entry[1]) <= DATA_STRING_REACH:
            result["preceding_string"] = describe(entry)

    j = bisect.bisect_left(offsets, end)

    if j < len(strings) and strings[j][0] - end <= DATA_STRING_REACH:
        result["following_string"] = describe(strings[j])

    return result


def relocation_association(an, rva, size):
    """
    PG-32. Relocated pointers around a data patch, and relocated
    pointers elsewhere that point at or just before it.
    """

    image = an.image

    slots = image.reloc_slots

    def describe(slot):
        return {
            "delta": slot - rva,
            "points_to": an.describe_address(image.pointer_at(slot))
        }

    result = {
        "in_relocated_slot": False,
        "preceding_relocation": None,
        "following_relocation": None,
        "pointer_refs": None
    }

    i = bisect.bisect_left(slots, rva + size) - 1

    if i >= 0:

        slot = slots[i]

        if slot + 8 > rva:
            result["in_relocated_slot"] = True
            i -= 1

    if i >= 0 and rva - slots[i] <= DATA_RELOCATION_REACH:
        result["preceding_relocation"] = describe(slots[i])

    j = bisect.bisect_left(slots, rva + size)

    if j < len(slots) and slots[j] - rva <= DATA_RELOCATION_REACH:
        result["following_relocation"] = describe(slots[j])

    target = nearest_at_or_before(
        an.pointer_targets,
        rva,
        DATA_REFERENCE_REACH
    )

    if (
        target is not None
        and image.section_of(target) is image.section_of(rva)
    ):

        pointer_slots = an.pointer_refs[target]

        result["pointer_refs"] = {
            "target_section_offset":
                image.locate(target)["section_offset"],
            "delta": rva - target,
            "slot_count": len(pointer_slots),
            "slots": [
                {
                    "section": image.locate(slot)["section"],
                    "section_offset":
                        image.locate(slot)["section_offset"]
                }
                for slot in pointer_slots[:4]
            ]
        }

    return result


def code_reference_association(an, rva):
    """
    The nearest address at or before the patch that code refers to,
    and which functions do. "The byte at +delta from the table that
    function F loads" can be found again in another build.
    """

    image = an.image

    target = nearest_at_or_before(
        an.code_ref_targets,
        rva,
        DATA_REFERENCE_REACH
    )

    if (
        target is None
        or image.section_of(target) is not image.section_of(rva)
    ):
        return None

    return {
        "ref_section_offset": image.locate(target)["section_offset"],
        "delta": rva - target,
        "reference_count": len(an.code_refs[target]),
        "referenced_by": an.referencing_functions(target)
    }


def enrich_data_patch(patch, an, section, o_data, masked_data):
    """
    PG-26 to PG-33: describe a data patch by what surrounds it instead
    of by its file offset.

    masked_data is the section with every relocated pointer zeroed, so
    the weak fingerprints do not change when the image is rebased or
    its contents move.
    """

    start = patch["file_offset"] - section["raw_offset"]

    original = bytes.fromhex(patch["original"])

    size = len(original)

    end = start + size

    rva = section["virtual_address"] + start

    # PG-26
    patch["rva"] = hex(rva)
    patch["section_offset"] = hex(start)

    #
    # The bytes the pattern hashes below are made of, so that a patch
    # applier can search for them. The weak pair has relocated pointers
    # zeroed.
    #

    wide_start = max(0, start - DATA_WIDE_CONTEXT)

    patch["wide_context_before"] = o_data[wide_start:start].hex()

    patch["wide_context_after"] = (
        o_data[end:end + DATA_WIDE_CONTEXT].hex()
    )

    patch["weak_context_before"] = masked_data[wide_start:start].hex()

    patch["weak_context_after"] = (
        masked_data[end:end + DATA_WIDE_CONTEXT].hex()
    )

    #
    # PG-29: hashes of the surroundings at several window sizes.
    #
    #   strong   exact bytes before + original + after
    #   weak     relocation-masked bytes before and after, with the
    #            patched bytes themselves left out
    #

    pattern_hashes = []

    for window in DATA_PATTERN_SIZES:

        before = o_data[max(0, start - window):start]
        after = o_data[end:end + window]

        weak_before = masked_data[max(0, start - window):start]
        weak_after = masked_data[end:end + window]

        pattern_hashes.append({

            "size":
                window,

            "before_hash":
                fingerprint([before.hex()]),

            "after_hash":
                fingerprint([after.hex()]),

            "strong_hash":
                fingerprint(
                    [before.hex(), original.hex(), after.hex()]
                ),

            "weak_hash":
                fingerprint(
                    [weak_before.hex(), str(size), weak_after.hex()]
                ),

            "strong_matches":
                count_occurrences(o_data, before, original, after),

            "weak_matches":
                count_occurrences(
                    masked_data, weak_before, size, weak_after
                )
        })

    reference = next(
        h
        for h in pattern_hashes
        if h["size"] == DATA_CONTEXT
    )

    # PG-27
    patch["strong_context_fingerprint"] = reference["strong_hash"]

    # PG-28
    patch["weak_context_fingerprint"] = reference["weak_hash"]

    patch["pattern_hashes"] = pattern_hashes

    def smallest_unique(field):

        for h in pattern_hashes:

            if h[field] == 1:
                return h["size"]

        return None

    # PG-30. Matches are counted inside the patch's own section.
    patch["uniqueness"] = {
        "strong_matches": reference["strong_matches"],
        "weak_matches": reference["weak_matches"],
        "score": uniqueness_score(reference["strong_matches"]),
        "weak_score": uniqueness_score(reference["weak_matches"]),
        "smallest_unique_window": smallest_unique("strong_matches"),
        "smallest_unique_weak_window": smallest_unique("weak_matches")
    }

    # PG-31
    patch["string_association"] = string_association(
        an.image,
        section["name"],
        start,
        end
    )

    patch["code_refs"] = code_reference_association(an, rva)

    # PG-32
    patch["relocation_association"] = relocation_association(
        an,
        rva,
        size
    )

    # PG-33. Made unique later by assign_unique_ids().
    patch["semantic_data_patch_id"] = "dat-" + fingerprint([
        section["name"],
        patch["classification"],
        patch["original"],
        patch["patched"],
        patch["weak_context_fingerprint"]
    ])

    return patch


def mask_relocations(image, section):
    """
    Section bytes with every relocated 64-bit pointer zeroed.
    """

    data = bytearray(section_bytes(image.data, section))

    base = section["virtual_address"]

    lo = bisect.bisect_left(image.reloc_slots, base)
    hi = bisect.bisect_left(image.reloc_slots, base + len(data))

    for slot in image.reloc_slots[lo:hi]:

        offset = slot - base

        data[offset:offset + 8] = bytes(
            len(data[offset:offset + 8])
        )

    return bytes(data)


def assign_unique_ids(patches, kind, field):
    """
    Two patches with identical content and surroundings get the same
    hash; number the repeats in file order so every ID is distinct.
    Returns how many IDs needed a suffix.
    """

    seen = {}

    repeated = 0

    for patch in patches:

        if patch["kind"] != kind:
            continue

        base = patch[field]

        seen[base] = seen.get(base, 0) + 1

        if seen[base] > 1:
            patch[field] = f"{base}-{seen[base]}"
            repeated += 1

    return repeated


###############################################################################
# INJECTION
###############################################################################

def analyze_injection(
    an,
    mod_image,
    new_section_names,
    patches
):
    """
    PG-34 to PG-40: everything needed to place the added sections at a
    different address in a different build.

    Every address-dependent instruction of the injected code is listed
    as a fixup with its target. Targets inside the added sections are
    relative to those sections; targets in the original image are also
    described by function, string or import so they can be found again.
    """

    new_sections = {
        name: mod_image.sections[name]
        for name in new_section_names
    }

    def is_internal(rva):

        s = mod_image.section_of(rva)

        return s is not None and s["name"] in new_sections

    def describe_target(rva):

        if is_internal(rva):

            out = mod_image.locate(rva)
            out["internal"] = True

            return out

        out = an.describe_address(rva)

        out["internal"] = False

        if out.get("kind") == "data":

            out["referenced_by"] = an.referencing_functions(rva)

            # Nearest address that code refers to, at or before rva
            out["anchor"] = code_reference_association(an, rva)

        return out

    #
    # PG-34: analyze the new sections
    #

    mod_functions = build_function_map(
        mod_image.pe,
        mod_image.data,
        mod_image.sections
    )

    mod_starts = {f["start"] for f in mod_functions}

    section_reports = []

    branch_fixups = []
    data_fixups = []
    unpaired_adrp = []

    edges = collections.Counter()

    indirect_transfers = 0

    for name, s in new_sections.items():

        base = s["virtual_address"]

        report = {
            "section": name,
            "kind": "code" if is_code_section(s) else "data",
            "virtual_address": base,
            "virtual_size": s["virtual_size"],
            "raw_size": s["raw_size"],
            "characteristics": s["characteristics"],
            "instruction_count": 0,
            "functions": [
                {
                    "section_offset": hex(f["start"] - base),
                    "size": f["end"] - f["start"],
                    "source": f["source"],
                    "pdata_flag": f["pdata_flag"]
                }
                for f in mod_functions
                if f["section"] == name
            ],
            "entry_points": []
        }

        section_reports.append(report)

        if not is_code_section(s):
            continue

        instructions = disassemble_section(
            mod_image.data,
            s,
            mod_starts
        )

        report["instruction_count"] = sum(
            1
            for ins in instructions
            if ins["mnemonic"] not in (SKIPDATA_MNEMONIC, "udf")
        )

        used_adrp = set()

        for ins in instructions:

            mnemonic = ins["mnemonic"]

            offset = hex(ins["rva"] - base)

            if mnemonic in INDIRECT_TRANSFERS:
                indirect_transfers += 1

            #
            # PG-37: branch fixups
            #

            if is_pc_relative_branch(mnemonic):

                target = extract_branch_target(ins["op_str"])

                if target is None:
                    continue

                described = describe_target(target)

                branch_fixups.append({
                    "section": name,
                    "section_offset": offset,
                    "type": mnemonic,
                    "bytes": ins["bytes"],
                    "target": described
                })

                edges[(
                    name,
                    described.get("section") or "<unmapped>",
                    "call" if mnemonic == "bl" else "branch"
                )] += 1

                continue

            #
            # PG-38: data fixups
            #

            info = ins["ref_info"]

            if info is None:
                continue

            described = describe_target(info["target"])

            fixup = {
                "section": name,
                "section_offset": offset,
                "type": info["kind"],
                "mnemonic": mnemonic,
                "bytes": ins["bytes"],
                "target": described
            }

            if info["adrp_rva"] is not None:

                used_adrp.add(info["adrp_rva"])

                fixup["adrp_section_offset"] = hex(
                    info["adrp_rva"] - base
                )

            data_fixups.append(fixup)

            edges[(
                name,
                described.get("section") or "<unmapped>",
                "data"
            )] += 1

        #
        # An ADRP whose low-12 use was not recognized still needs its
        # page rewritten; list it so nothing is silently missed.
        #

        for ins in instructions:

            if (
                ins["mnemonic"] == "adrp"
                and ins["rva"] not in used_adrp
            ):
                page = extract_branch_target(ins["op_str"])

                unpaired_adrp.append({
                    "section": name,
                    "section_offset": hex(ins["rva"] - base),
                    "bytes": ins["bytes"],
                    "page": describe_target(page)
                    if page is not None
                    else None
                })

    #
    # PG-35: split the fixups into internal and external
    #

    internal_references = [
        {
            "section": f["section"],
            "section_offset": f["section_offset"],
            "type": f["type"],
            "target_section": f["target"]["section"],
            "target_section_offset": f["target"]["section_offset"]
        }
        for f in branch_fixups + data_fixups
        if f["target"].get("internal")
    ]

    #
    # PG-36: relocatable references that are not instructions:
    # absolute pointers stored in the new sections
    #

    relocations = []

    for name, s in new_sections.items():

        base = s["virtual_address"]

        end = base + max(s["virtual_size"], s["raw_size"])

        for slot in mod_image.reloc_slots:

            if not base <= slot < end:
                continue

            target = mod_image.pointer_at(slot)

            described = (
                describe_target(target)
                if target is not None
                else None
            )

            relocations.append({
                "section": name,
                "section_offset": hex(slot - base),
                "type": "dir64",
                "target": described
            })

            edges[(
                name,
                (described or {}).get("section") or "<unmapped>",
                "pointer"
            )] += 1

    #
    # Entry points: where the patched original code jumps in
    #

    entry_points = {}

    for patch in patches:

        if patch["kind"] != "arm64_instruction_block":
            continue

        for ins in patch["instructions"]:

            target_section = ins["patch_target_section"]

            if target_section not in new_sections:
                continue

            key = (target_section, ins["patch_target_offset"])

            entry_points.setdefault(key, []).append({
                "rva": ins["rva"],
                "section": patch["section"],
                "function": ins["function"],
                "patched": ins["patched"],
                "semantic_block_id": patch["semantic_block_id"]
            })

            edges[(patch["section"], target_section, "hook")] += 1

    for report in section_reports:

        report["entry_points"] = [
            {
                "section_offset": offset,
                "hooked_from": sites
            }
            for (name, offset), sites in sorted(entry_points.items())
            if name == report["section"]
        ]

    #
    # Unwind entries added for the injected functions
    #

    pdata_additions = []

    for begin, length, flag, unwind in parse_pdata(
        mod_image.pe,
        mod_image.data
    ):

        if not is_internal(begin):
            continue

        location = mod_image.locate(begin)

        entry = {
            "section": location["section"],
            "section_offset": location["section_offset"],
            "length": length,
            "flag": flag,
            "unwind_data": hex(unwind),
            "xdata": None
        }

        if flag == 0:
            entry["xdata"] = describe_target(unwind)

        pdata_additions.append(entry)

    #
    # PG-39: relocation graph
    #

    nodes = sorted({
        name
        for source, target, _kind in edges
        for name in (source, target)
    })

    graph = {
        "nodes": [
            {
                "section": name,
                "injected": name in new_sections
            }
            for name in nodes
        ],
        "edges": [
            {
                "from": source,
                "to": target,
                "kind": kind,
                "count": count
            }
            for (source, target, kind), count in sorted(edges.items())
            if count
        ]
    }

    external = [
        f
        for f in branch_fixups + data_fixups
        if not f["target"].get("internal")
    ]

    #
    # PG-40: the package
    #

    return {

        "sections":
            section_reports,

        "internal_references":
            internal_references,

        "branch_fixups":
            branch_fixups,

        "data_fixups":
            data_fixups,

        "unpaired_adrp":
            unpaired_adrp,

        "relocations":
            relocations,

        "pdata_additions":
            pdata_additions,

        "graph":
            graph,

        "summary": {

            "sections":
                len(section_reports),

            "branch_fixups":
                len(branch_fixups),

            "data_fixups":
                len(data_fixups),

            "internal_references":
                len(internal_references),

            "external_references":
                len(external),

            # External targets that are plain data with no function,
            # string or import to find them by
            "external_unanchored":
                sum(
                    1
                    for f in external
                    if f["target"].get("kind") in ("data", "unmapped")
                    and not f["target"].get("referenced_by")
                    and not f["target"].get("anchor")
                ),

            "unpaired_adrp":
                len(unpaired_adrp),

            "relocations":
                len(relocations),

            "pdata_additions":
                len(pdata_additions),

            "entry_points":
                len(entry_points),

            # BLR / BR / RET need no fixup
            "indirect_transfers":
                indirect_transfers
        }
    }


###############################################################################
# VALIDATION
###############################################################################

def validate_patch_coverage(
    original_data,
    modified_data,
    original_sections,
    modified_sections,
    patches
):
    """
    Every byte that differs inside a section present in both files must
    be covered by a data or instruction patch. New sections and the
    overlay are carried whole, and header fields are carried as
    metadata, so they are counted separately instead of being compared
    by file offset.
    """

    changed = set()

    for name in set(original_sections) & set(modified_sections):

        o = original_sections[name]

        o_data = section_bytes(original_data, o)
        m_data = section_bytes(modified_data, modified_sections[name])

        if o_data == m_data:
            continue

        base = o["raw_offset"]

        changed.update(
            base + i
            for i, (a, b) in enumerate(zip(o_data, m_data))
            if a != b
        )

    covered = set()

    new_section_bytes = 0
    overlay_bytes = 0

    for patch in patches:

        kind = patch["kind"]

        if kind == "data":

            offset = patch["file_offset"]

            covered.update(
                range(offset, offset + len(patch["original"]) // 2)
            )

        elif kind == "arm64_instruction_block":

            for instruction in patch["instructions"]:

                offset = instruction["file_offset"]

                covered.update(
                    range(
                        offset,
                        offset + len(instruction["original_bytes"]) // 2
                    )
                )

        elif kind == "arm64_jump_table":

            for entry in patch["entries"]:

                offset = entry["file_offset"]

                covered.update(
                    range(offset, offset + len(entry["original"]) // 2)
                )

        elif kind == "section_add":

            new_section_bytes += patch["raw_size"]

        elif kind == "overlay":

            overlay_bytes += patch["patched_size"]

    missing = changed - covered

    coverage = 100.0

    if changed:
        coverage = len(changed & covered) / len(changed) * 100.0

    progress(f"Section bytes changed: {len(changed):,}")
    progress(f"Covered by patches:    {len(changed & covered):,}")
    progress(f"Missing:               {len(missing):,}")
    progress(f"Coverage:              {coverage:.2f}%")

    return {
        "actual_changed_bytes": len(changed),
        "covered_changed_bytes": len(changed & covered),
        "missing_changed_bytes": len(missing),
        "extra_covered_bytes": len(covered - changed),
        "coverage_percent": round(coverage, 2),
        "new_section_bytes": new_section_bytes,
        "overlay_bytes": overlay_bytes,
        "first_missing_offsets": [hex(x) for x in sorted(missing)[:16]]
    }


def summarize_semantics(patches):
    """
    How many patches can be located without an address, by each means.
    """

    blocks = [
        p
        for p in patches
        if p["kind"] == "arm64_instruction_block"
    ]

    data = [
        p
        for p in patches
        if p["kind"] == "data"
    ]

    def anchored(patch):

        return bool(
            patch["code_refs"]
            or patch["relocation_association"]["pointer_refs"]
            or patch["relocation_association"]["in_relocated_slot"]
            or any(patch["string_association"].values())
        )

    return {

        "instruction_blocks":
            len(blocks),

        "blocks_with_unique_function":
            sum(
                1
                for p in blocks
                if p["strength"]["function_fingerprint_unique"]
            ),

        "blocks_with_unique_context":
            sum(
                1
                for p in blocks
                if p["strength"]["smallest_unique_radius"] is not None
            ),

        "blocks_without_unique_locator":
            sum(
                1
                for p in blocks
                if not p["strength"]["function_fingerprint_unique"]
                and p["strength"]["smallest_unique_radius"] is None
            ),

        "data_patches":
            len(data),

        "data_unique_strong":
            sum(
                1
                for p in data
                if p["uniqueness"]["smallest_unique_window"] is not None
            ),

        "data_unique_weak":
            sum(
                1
                for p in data
                if p["uniqueness"]["smallest_unique_weak_window"]
                is not None
            ),

        "data_with_code_reference":
            sum(1 for p in data if p["code_refs"]),

        "data_with_pointer_reference":
            sum(
                1
                for p in data
                if p["relocation_association"]["pointer_refs"]
            ),

        "data_with_string_association":
            sum(
                1
                for p in data
                if any(p["string_association"].values())
            ),

        # Neither a unique byte pattern nor any anchor
        "data_without_locator":
            sum(
                1
                for p in data
                if p["uniqueness"]["smallest_unique_window"] is None
                and p["uniqueness"]["smallest_unique_weak_window"]
                is None
                and not anchored(p)
            )
    }


###############################################################################
# MAIN
###############################################################################

SECTION_HEADER_FIELDS = (
    "virtual_address",
    "virtual_size",
    "raw_offset",
    "raw_size",
    "characteristics",
)

#
# A change to any of these in a section that exists in both files moves
# data around, which the in-place patch format cannot express.
#
LAYOUT_FIELDS = (
    "virtual_address",
    "raw_offset",
    "raw_size",
)


# Two files are taken for different builds when more than this share
# of the instruction words of their common code sections differs, and
# more than this many. A patch made by hand changes a few instructions
# in place and puts everything else into added sections; code that
# moved by one instruction differs almost everywhere.
DIFFERENT_BUILD_SHARE = 0.10
DIFFERENT_BUILD_WORDS = 1000


def different_builds(
    original_data, modified_data, original_sections, modified_sections
):
    """
    Reasons why the modified file cannot be a patched copy of the
    original one ([] when it can): a section of both that moved or
    changed its size, or code that differs nearly everywhere.
    """

    reasons = []

    words = 0
    differing = 0

    for name in sorted(set(original_sections) & set(modified_sections)):

        o = original_sections[name]
        m = modified_sections[name]

        moved = [
            f"{name}: {field} changed "
            f"0x{o[field]:X} -> 0x{m[field]:X}; "
            f"moved or resized sections are not supported"
            for field in LAYOUT_FIELDS
            if o[field] != m[field]
        ]

        reasons.extend(moved)

        if moved or not is_code_section(o):
            continue

        o_data = section_bytes(original_data, o)
        m_data = section_bytes(modified_data, m)

        count = min(len(o_data), len(m_data)) // 4

        words += count

        if o_data != m_data:

            differing += sum(
                1
                for i in range(0, 4 * count, 4)
                if o_data[i:i + 4] != m_data[i:i + 4]
            )

    if (
        differing > DIFFERENT_BUILD_WORDS
        and differing > DIFFERENT_BUILD_SHARE * words
    ):
        reasons.append(
            f"{differing:,} of {words:,} instruction words of the "
            f"sections both files have differ "
            f"({100 * differing / max(1, words):.0f}%)"
        )

    return reasons


def graph_identity_addresses(patches, injection):
    """
    Addresses of the original image that another build must be able to
    find again by what they are in the pointer graph: every data
    patch, what a changed pointer led to and leads to, and everything
    in the original image that added data points to.
    """

    rvas = set()

    def add(description):

        if (
            not description
            or description.get("internal")
            or description.get("kind") != "data"
            or description.get("rva") is None
        ):
            return

        rvas.add(int(description["rva"], 16))

    for patch in patches:

        if patch.get("kind") != "data" or patch.get("rva") is None:
            continue

        rvas.add(int(patch["rva"], 16))

        pointer = patch.get("pointer") or {}

        add(pointer.get("original"))
        add(pointer.get("patched"))

    for relocation in (injection or {}).get("relocations") or []:
        add(relocation.get("target"))

    return sorted(rvas)


def describe_relocation_table(mod_image, new_section_names):
    """
    Where the modified image keeps its base relocation table when that
    is inside an added section. patch_apply rebuilds the table there
    for other builds.
    """

    directory = mod_image.pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]

    s = mod_image.section_of(directory.VirtualAddress)

    if s is None or s["name"] not in new_section_names:
        return None

    offset = directory.VirtualAddress - s["virtual_address"]

    return {
        "section": s["name"],
        "section_offset": offset,
        "size": directory.Size,
        # Nothing follows the table in the section
        "at_end": offset + directory.Size >= s["virtual_size"]
    }


def find_preserve_sections(pe, common):
    """
    Sections whose bytes patch_apply must restore after the PE is
    rebuilt: the one holding the resource directory.
    """

    index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]

    directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[index]

    if not directory.VirtualAddress:
        return []

    name, _offset = rva_to_section_offset(pe, directory.VirtualAddress)

    return [name] if name in common else []


def collect_candidates(path, workdir):
    """
    Driver binaries found in a file or folder: .sys files as they are,
    .cab archives unpacked with Windows' expand.exe.
    Returns {sha256: (label, bytes)}.
    """

    import os
    import subprocess

    files = []

    if os.path.isdir(path):

        for root, _dirs, names in os.walk(path):
            files.extend(os.path.join(root, n) for n in sorted(names))

    else:

        files.append(path)

    found = {}

    def add(label, file_path):

        with open(file_path, "rb") as f:
            data = f.read()

        if data[:2] == b"MZ":
            found.setdefault(sha256_bytes(data), (label, data))

    expand = os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"),
        "System32",
        "expand.exe"
    )

    for index, file_path in enumerate(files):

        lower = file_path.lower()

        if lower.endswith(".sys"):

            add(file_path, file_path)

        elif lower.endswith(".cab"):

            out = os.path.join(workdir, f"cab{index}")

            os.makedirs(out, exist_ok=True)

            result = subprocess.run(
                [expand, file_path, "-F:*.sys", out],
                capture_output=True
            )

            if result.returncode != 0:
                progress(f"Could not unpack {file_path}")
                continue

            for root, _dirs, names in os.walk(out):
                for n in sorted(names):
                    add(
                        f"{file_path} : {n}",
                        os.path.join(root, n)
                    )

    return found


def count_section_differences(pe_a, data_a, pe_b, data_b):
    """
    Bytes that differ between two images with the same section layout,
    or None when the layouts are not compatible.
    """

    sections_b = {section_name(s): s for s in pe_b.sections}

    total = 0

    for a in pe_a.sections:

        b = sections_b.get(section_name(a))

        if (
            b is None
            or a.VirtualAddress != b.VirtualAddress
            or a.SizeOfRawData != b.SizeOfRawData
        ):
            return None

        x = data_a[a.PointerToRawData:a.PointerToRawData + a.SizeOfRawData]
        y = data_b[b.PointerToRawData:b.PointerToRawData + b.SizeOfRawData]

        if x == y:
            continue

        for i in range(0, len(x), 4096):

            cx = x[i:i + 4096]
            cy = y[i:i + 4096]

            if cx != cy:
                total += sum(1 for p, q in zip(cx, cy) if p != q)

    return total


def find_base(modified_path, archive_path, save_path):
    """
    Among the binaries of an archive, the one the modified file was
    made from: same section layout and the fewest differing bytes.
    Writes it to save_path and returns that path.
    """

    import tempfile

    with open(modified_path, "rb") as f:
        modified = f.read()

    modified_pe = pefile.PE(data=modified, fast_load=True)

    with tempfile.TemporaryDirectory() as workdir:
        candidates = collect_candidates(archive_path, workdir)

    progress(
        f"Base search: {len(candidates):,} distinct binaries "
        f"in {archive_path}"
    )

    ranking = []

    for digest, (label, data) in candidates.items():

        try:
            pe = pefile.PE(data=data, fast_load=True)
        except pefile.PEFormatError:
            continue

        if pe.FILE_HEADER.Machine != modified_pe.FILE_HEADER.Machine:
            continue

        # Every section of the candidate must still be in the
        # modified file, at the same place
        differences = count_section_differences(
            pe, data, modified_pe, modified
        )

        if differences is None:
            continue

        ranking.append((
            differences,
            pe.FILE_HEADER.TimeDateStamp
            != modified_pe.FILE_HEADER.TimeDateStamp,
            label,
            digest,
        ))

    ranking.sort()

    if not ranking:

        print(
            "ERROR: no binary in the archive has the section layout "
            "of the modified file; its base is not there."
        )

        sys.exit(2)

    for differences, other_stamp, label, digest in ranking[:5]:

        progress(
            f"  {differences:>9,} bytes differ"
            f"{'' if other_stamp else '  (same build timestamp)'}"
            f"  {digest[:16]}  {label}"
        )

    best = ranking[0]

    if len(ranking) > 1 and ranking[1][0] == best[0]:

        print(
            "ERROR: two different binaries are equally close to the "
            "modified file; pass the original explicitly."
        )

        sys.exit(2)

    with open(save_path, "wb") as f:
        f.write(candidates[best[3]][1])

    print(
        f"Base identified: {best[2]}\n"
        f"  sha256 {best[3]}\n"
        f"  copied to {save_path}"
    )

    return save_path


def main():

    import os

    if len(sys.argv) != 4:

        print(
            "Usage:\n"
            "patchgen.py "
            "original.sys "
            "modified.sys "
            "output.patch.json\n"
            "\n"
            "original.sys may also be a folder or a .cab archive of "
            "unmodified drivers;\n"
            "the one the modified file was made from is then "
            "identified and copied\n"
            "next to the output as <output>.original.sys"
        )

        sys.exit(1)

    if os.path.isdir(sys.argv[1]) or sys.argv[1].lower().endswith(".cab"):

        sys.argv[1] = find_base(
            sys.argv[2],
            sys.argv[1],
            os.path.splitext(sys.argv[3])[0] + ".original.sys"
        )

    original_path = sys.argv[1]
    modified_path = sys.argv[2]
    output_path = sys.argv[3]

    #
    # The files are diffed exactly as they are on disk. Timestamp,
    # checksum and certificate live in the headers and the overlay,
    # which are captured as metadata rather than diffed.
    #

    with open(original_path, "rb") as f:
        original_data = f.read()

    with open(modified_path, "rb") as f:
        modified_data = f.read()

    original_pe = pefile.PE(data=original_data)
    modified_pe = pefile.PE(data=modified_data)

    errors = []

    for label, pe in (
        ("original", original_pe),
        ("modified", modified_pe),
    ):
        if pe.FILE_HEADER.Machine != IMAGE_FILE_MACHINE_ARM64:
            errors.append(
                f"{label} is not an ARM64 image "
                f"(machine 0x{pe.FILE_HEADER.Machine:X})"
            )

    if errors:
        for error in errors:
            print(f"ERROR: {error}")
        sys.exit(2)

    original_sections = build_section_map(original_pe)
    modified_sections = build_section_map(modified_pe)

    exclude_moved_unwind_table(
        modified_pe, original_sections, modified_sections
    )

    original_image = Image(original_pe, original_data, original_sections)
    modified_image = Image(modified_pe, modified_data, modified_sections)

    progress(f"Original size: {len(original_data):,}")
    progress(f"Modified size: {len(modified_data):,}")

    progress(
        f"Original image size: "
        f"0x{original_pe.OPTIONAL_HEADER.SizeOfImage:X}"
    )

    progress(
        f"Modified image size: "
        f"0x{modified_pe.OPTIONAL_HEADER.SizeOfImage:X}"
    )

    for label, sections in (
        ("ORIG", original_sections),
        ("MOD ", modified_sections),
    ):
        for s in sections.values():
            progress(
                f"{label} {s['name']:<8} "
                f"RVA=0x{s['virtual_address']:X} "
                f"VSZ=0x{s['virtual_size']:X} "
                f"RAW=0x{s['raw_offset']:X} "
                f"SIZE=0x{s['raw_size']:X}"
            )

    #
    # Not the same build: said at once. Everything below compares the
    # two files address by address, which means nothing then and takes
    # very long (every instruction differs).
    #

    different = different_builds(
        original_data, modified_data, original_sections, modified_sections
    )

    if different:

        for error in different:
            print(f"ERROR: {error}")

        print(
            "\nThe modified file is not a patched copy of the original "
            "file: it is another build of\nthe driver (or its sections "
            "were moved). patchgen needs the unmodified file that the\n"
            "modified one was made from.\n"
            "To carry a patch to another build, generate it from that "
            "pair and apply it to the\nother build with patch_apply.\n"
            "\nNo patch file written."
        )

        sys.exit(2)

    header_size = min(
        original_pe.OPTIONAL_HEADER.SizeOfHeaders,
        modified_pe.OPTIONAL_HEADER.SizeOfHeaders
    )

    header_changes = sum(
        1
        for a, b in zip(
            original_data[:header_size],
            modified_data[:header_size]
        )
        if a != b
    )

    progress(f"Header bytes changed: {header_changes:,}")

    #
    # Section characterization
    #

    section_analysis = []

    for name in sorted(
        set(original_sections) | set(modified_sections)
    ):

        if name in original_sections:
            section_analysis.append(
                characterize_section(
                    original_data,
                    original_sections[name]
                )
            )
        else:
            section_analysis.append(
                characterize_section(
                    modified_data,
                    modified_sections[name]
                )
            )

    analysis_by_name = {
        s["section"]: s
        for s in section_analysis
    }

    for s in section_analysis:
        progress(
            f"{s['section']:<12} "
            f"type={s['type']} "
            f"score={s['code_score']} "
            f"density={s['instruction_density']} "
            f"branches={s['branch_ratio']} "
            f"entropy={s['entropy']}"
        )

    #
    # Function map of the original image. Common sections keep their
    # layout, so the same starts apply to the modified disassembly.
    #

    functions = build_function_map(
        original_pe,
        original_data,
        original_sections
    )

    function_starts = {f["start"] for f in functions}

    progress(
        f"Function map: {len(functions):,} functions "
        f"({sum(1 for f in functions if f['source'] == 'pdata'):,} "
        f"from .pdata, "
        f"{sum(1 for f in functions if f['source'] == 'call_target'):,} "
        f"from call targets)"
    )

    #
    # Disassemble every code section of the original up front, so that
    # fingerprints and contexts can be counted across the whole image.
    #

    original_disassembly = {}

    for name, s in original_sections.items():

        if not is_code_section(s):
            continue

        original_disassembly[name] = disassemble_section(
            original_data,
            s,
            function_starts
        )

        assign_functions(original_disassembly[name], functions)

    build_call_graph(original_disassembly, functions)

    progress(
        f"Call graph: "
        f"{sum(len(f['calls']) for f in functions):,} direct call sites, "
        f"{sum(f['unresolved_calls'] for f in functions):,} unresolved"
    )

    an = Analysis(original_image, functions, original_disassembly)

    progress(
        f"References: "
        f"{len(an.code_refs):,} addresses taken by code, "
        f"{len(original_image.reloc_slots):,} relocated pointers, "
        f"{len(original_image.imports):,} imports"
    )

    patches = []

    #
    # Section additions, in the order they appear in the modified file
    #

    new_section_names = []

    for name, s in modified_sections.items():

        if name in original_sections:
            continue

        new_section_names.append(name)

        raw = section_bytes(modified_data, s)

        instruction_count = 0

        if is_code_section(s):
            instruction_count = len(
                disassemble_section(modified_data, s)
            )

        patches.append({
            "kind": "section_add",
            "section": name,
            "virtual_address": s["virtual_address"],
            "raw_offset": s["raw_offset"],
            "characteristics": s["characteristics"],
            "virtual_size": s["virtual_size"],
            "raw_size": s["raw_size"],
            "contents": base64.b64encode(raw).decode(),
            "instruction_count": instruction_count,
            "analysis": analysis_by_name[name]
        })

        progress(f"SECTION ADD {name} {len(raw):,} bytes")

    #
    # Section removals
    #

    for name in sorted(
        set(original_sections) - set(modified_sections)
    ):
        patches.append({
            "kind": "section_remove",
            "section": name
        })

    #
    # Common sections
    #

    common_sections = sorted(
        set(original_sections) & set(modified_sections)
    )

    section_updates = []

    for index, name in enumerate(common_sections, start=1):

        progress(f"[COMMON {index}/{len(common_sections)}] {name}")

        o = original_sections[name]
        m = modified_sections[name]

        #
        # Header changes of an existing section
        #

        changed_fields = {
            field: {
                "original": o[field],
                "patched": m[field]
            }
            for field in SECTION_HEADER_FIELDS
            if o[field] != m[field]
        }

        if changed_fields:

            section_updates.append({
                "section": name,
                **changed_fields
            })

            progress(
                f"{name}: header changed: "
                f"{', '.join(changed_fields)}"
            )

        for field in LAYOUT_FIELDS:
            if field in changed_fields:
                errors.append(
                    f"{name}: {field} changed "
                    f"0x{o[field]:X} -> 0x{m[field]:X}; "
                    f"moved or resized sections are not supported"
                )

        o_data = section_bytes(original_data, o)
        m_data = section_bytes(modified_data, m)

        if o_data == m_data:
            progress(f"{name}: unchanged")
            continue

        if is_code_section(o):

            section_patches = generate_instruction_patches(
                disassemble_section(
                    modified_data,
                    m,
                    function_starts
                ),
                name,
                modified_pe,
                an
            )

            blocks = [
                p
                for p in section_patches
                if p["kind"] == "arm64_instruction_block"
            ]

            progress(
                f"{name}: "
                f"{len(blocks):,} instruction blocks, "
                f"{sum(p['instruction_count'] for p in blocks):,} "
                f"instructions"
            )

            if len(blocks) != len(section_patches):

                progress(
                    f"{name}: "
                    f"{len(section_patches) - len(blocks):,} jump tables "
                    f"of switch statements with changed entries"
                )

        else:

            base = o["virtual_address"]

            section_patches = generate_data_patches(
                o_data,
                m_data,
                name,
                o["raw_offset"],
                sorted({
                    slot - base
                    for image in (original_image, modified_image)
                    for slot in image.reloc_slots
                    if base <= slot < base + len(o_data)
                })
            )

            masked_data = mask_relocations(original_image, o)

            for patch in section_patches:

                enrich_data_patch(patch, an, o, o_data, masked_data)

                patch["object"] = enclosing_object(
                    an, o, int(patch["rva"], 16)
                )

                if patch["classification"] == "pointer":

                    patch["pointer"] = describe_pointer_change(
                        an,
                        modified_image,
                        new_section_names,
                        int(patch["rva"], 16)
                    )

            progress(
                f"{name}: "
                f"{len(section_patches):,} data patches"
            )

        patches.extend(section_patches)

    repeated_ids = {
        "semantic_block_id": assign_unique_ids(
            patches, "arm64_instruction_block", "semantic_block_id"
        ),
        "semantic_patch_id": assign_unique_ids(
            patches, "arm64_instruction_block", "semantic_patch_id"
        ),
        "semantic_data_patch_id": assign_unique_ids(
            patches, "data", "semantic_data_patch_id"
        )
    }

    #
    # Relocations
    #

    o_relocs = enumerate_relocations(original_pe)
    m_relocs = enumerate_relocations(modified_pe)

    for kind, relocs in (
        ("relocation_add", m_relocs - o_relocs),
        ("relocation_remove", o_relocs - m_relocs),
    ):
        for section, offset, typ in sorted(relocs):
            patches.append({
                "kind": kind,
                "section": section,
                "offset": offset,
                "reloc_type": typ
            })

    #
    # Overlay
    #

    orig_overlay = original_data[overlay_start(original_sections):]
    mod_overlay = modified_data[overlay_start(modified_sections):]

    progress(f"Original overlay: {len(orig_overlay):,}")
    progress(f"Modified overlay: {len(mod_overlay):,}")

    if orig_overlay != mod_overlay:

        patches.append({
            "kind": "overlay",
            "original_size": len(orig_overlay),
            "patched_size": len(mod_overlay),
            "contents": base64.b64encode(mod_overlay).decode()
        })

    #
    # Injection metadata
    #

    injection = analyze_injection(
        an,
        modified_image,
        new_section_names,
        patches
    )

    progress(
        f"Injection: "
        f"{injection['summary']['branch_fixups']:,} branch fixups, "
        f"{injection['summary']['data_fixups']:,} data fixups, "
        f"{injection['summary']['entry_points']:,} entry points"
    )

    #
    # Validation
    #

    validation = validate_patch_coverage(
        original_data,
        modified_data,
        original_sections,
        modified_sections,
        patches
    )

    validation["header_changed_bytes"] = header_changes

    if validation["missing_changed_bytes"]:
        errors.append(
            f"{validation['missing_changed_bytes']:,} changed bytes "
            f"are not covered by any patch, first at "
            f"{', '.join(validation['first_missing_offsets'])}"
        )

    if errors:

        for error in errors:
            print(f"ERROR: {error}")

        print("\nNo patch file written.")

        sys.exit(2)

    #
    # Statistics
    #

    def count(kind):
        return sum(
            1
            for p in patches
            if p["kind"] == kind
        )

    analysis = {

        "instruction_patch_blocks":
            count("arm64_instruction_block"),

        "instruction_patches":
            sum(
                p["instruction_count"]
                for p in patches
                if p["kind"] == "arm64_instruction_block"
            ),

        "data_patches":
            count("data"),

        "section_adds":
            count("section_add"),

        "section_removes":
            count("section_remove"),

        "relocation_adds":
            count("relocation_add"),

        "relocation_removes":
            count("relocation_remove"),

        "overlay_size_original":
            len(orig_overlay),

        "overlay_size_modified":
            len(mod_overlay),

        "original_sha256":
            sha256_bytes(original_data),

        "modified_sha256":
            sha256_bytes(modified_data)
    }

    if count("arm64_jump_table"):

        analysis["jump_table_patches"] = count("arm64_jump_table")

        analysis["jump_table_entries"] = sum(
            len(p["entries"])
            for p in patches
            if p["kind"] == "arm64_jump_table"
        )

    patched_functions = {}

    unresolved_instructions = 0

    for p in patches:

        if p["kind"] != "arm64_instruction_block":
            continue

        for ins in p["instructions"]:

            if ins["function"] is None:
                unresolved_instructions += 1
                continue

            start = int(ins["function"]["start_rva"], 16)

            if start not in patched_functions:

                patched_functions[start] = describe_function(
                    an.function_at(start),
                    an,
                    detail=True
                )

    fingerprinted = [
        f
        for f in functions
        if f["semantic_fingerprint"] is not None
    ]

    function_map = {

        "functions":
            len(functions),

        "from_pdata":
            sum(1 for f in functions if f["source"] == "pdata"),

        "from_call_targets":
            sum(1 for f in functions if f["source"] == "call_target"),

        "unique_semantic_fingerprints":
            sum(1 for f in fingerprinted if an.function_is_unique(f)),

        "unique_bytes_fingerprints":
            sum(
                1
                for f in fingerprinted
                if an.fingerprint_counts["bytes"][
                    f["bytes_fingerprint"]
                ] == 1
            ),

        "direct_call_sites":
            sum(len(f["calls"]) for f in functions),

        "unresolved_call_sites":
            sum(f["unresolved_calls"] for f in functions),

        "patched_instructions_without_function":
            unresolved_instructions,

        "patched_functions":
            [
                patched_functions[start]
                for start in sorted(patched_functions)
            ]
    }

    progress(
        f"Patched functions: {len(patched_functions):,}, "
        f"patched instructions outside any function: "
        f"{unresolved_instructions:,}"
    )

    semantics = summarize_semantics(patches)

    semantics["repeated_ids"] = repeated_ids

    output = {

        "format_version": FORMAT_VERSION,

        "arch": "arm64",

        "preserve_sections":
            find_preserve_sections(
                original_pe,
                common_sections
            ),

        "size_of_image":
            modified_pe.OPTIONAL_HEADER.SizeOfImage,

        "size_of_code":
            modified_pe.OPTIONAL_HEADER.SizeOfCode,

        "size_of_initialized_data":
            modified_pe.OPTIONAL_HEADER.SizeOfInitializedData,

        "size_of_uninitialized_data":
            modified_pe.OPTIONAL_HEADER.SizeOfUninitializedData,

        "checksum":
            modified_pe.OPTIONAL_HEADER.CheckSum,

        "time_date_stamp":
            modified_pe.FILE_HEADER.TimeDateStamp,

        "data_directories":
            capture_data_directories(modified_pe),

        "section_updates":
            section_updates,

        "function_map":
            function_map,

        "address_map":
            addrmap.build_record(an),

        "graph_identity":
            graphid.build_record(
                an,
                graph_identity_addresses(patches, injection),
            ),

        "relocation_table":
            describe_relocation_table(modified_image, new_section_names),

        "injection":
            injection,

        "semantics":
            semantics,

        "analysis":
            analysis,

        "validation":
            validation,

        "sections":
            section_analysis,

        "patch_count":
            len(patches),

        "patches":
            patches
    }

    with open(
        output_path,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            output,
            f,
            indent=2
        )

    print(
        json.dumps(
            analysis,
            indent=2
        )
    )

    print(
        json.dumps(
            semantics,
            indent=2
        )
    )

    print(
        f"\nGenerated "
        f"{len(patches)} patches"
    )


if __name__ == "__main__":
    main()
