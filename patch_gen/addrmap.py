# addrmap.py
#
# Address translation between two builds of one driver.
#
# patchgen records a compact description of the ORIGINAL image
# (build_record). patch_apply compares it with the binary being patched
# (AddressMap) and can then answer "where is original RVA x in this
# build?" for functions, code and data, without having the original
# file.
#
# What is compared
#
#   functions   semantic fingerprint, then call order, pointer tables
#               and position between already matched neighbours
#   data        hashes of 32-byte windows in which every relocated
#               pointer is replaced by a description of what it points
#               to (so the window survives the pointee moving)
#   pointers    two matched pointer slots give a matched pointee pair

from __future__ import annotations

import base64
import bisect
import hashlib
import json
import struct
import zlib

WINDOW = 32
STEP = 8
HASH_SIZE = 5

RECORD_VERSION = 3

# Fewest matched callers plus callees that identify a function by its
# place in the call graph (function_by_calls)
MIN_CALL_RELATIONS = 4

IMAGE_SCN_CODE = 0x20000020

# resource, exception, security, base relocation
_SKIPPED_DIRECTORIES = (2, 3, 4, 5)

# Confidence of a translation, by how it was obtained
SCORES = {
    "identical_function": 0.95,
    "unique_window": 0.92,
    "code_reference": 0.92,
    "pointer": 0.88,
    "call_order": 0.85,
    "pointer_table": 0.85,
    "extended": 0.85,
    "object_offset": 0.7,
    "neighbour_order": 0.6,
    "interpolated": 0.55,
}

_PRIORITY = [
    "identical_function",
    "unique_window",
    "code_reference",
    "pointer",
    "call_order",
    "pointer_table",
    "extended",
    "object_offset",
    "neighbour_order",
    "interpolated",
]


def _digest(data):
    return hashlib.blake2b(data, digest_size=HASH_SIZE).digest()


def _is_code(section):
    return bool(section["characteristics"] & IMAGE_SCN_CODE)


def data_sections(image):
    """
    Initialized data sections whose contents are worth aligning.
    """

    skipped = set()

    directories = image.pe.OPTIONAL_HEADER.DATA_DIRECTORY

    for index in _SKIPPED_DIRECTORIES:

        if index >= len(directories):
            continue

        rva = directories[index].VirtualAddress

        section = image.section_of(rva) if rva else None

        if section is not None and section["virtual_address"] == rva:
            skipped.add(section["name"])

    return [
        s
        for s in image.sections.values()
        if s["raw_size"]
        and not _is_code(s)
        and s["name"] not in skipped
    ]


class Views:
    """
    Two renderings of every data section.

    plain      relocated pointers zeroed
    described  relocated pointers replaced by a hash of their pointee

    The description of a pointee that is data is its first bytes with
    its own pointers described in turn, one level down. An array of
    pointers to named nodes is therefore identified by the names, not
    just by being an array of pointers.
    """

    def __init__(self, an):

        self.an = an

        image = an.image

        self.sections = data_sections(image)

        self.plain = {}
        self.described = {}

        slots_of = {}

        for s in self.sections:

            data = bytearray(
                image.data[s["raw_offset"]:s["raw_offset"] + s["raw_size"]]
            )

            base = s["virtual_address"]

            lo = bisect.bisect_left(image.reloc_slots, base)
            hi = bisect.bisect_left(image.reloc_slots, base + len(data) - 7)

            slots_of[s["name"]] = image.reloc_slots[lo:hi]

            for slot in slots_of[s["name"]]:
                data[slot - base:slot - base + 8] = bytes(8)

            self.plain[s["name"]] = bytes(data)

        # Level 1: pointees described by their plain bytes.
        # Level 2: pointees described by their level 1 bytes.
        source = self.plain

        for _level in (1, 2):

            described = {}

            for s in self.sections:

                data = bytearray(self.plain[s["name"]])

                base = s["virtual_address"]

                for slot in slots_of[s["name"]]:

                    data[slot - base:slot - base + 8] = (
                        b"\xA5"
                        + hashlib.blake2b(
                            self.describe(image.pointer_at(slot), source),
                            digest_size=7,
                        ).digest()
                    )

                described[s["name"]] = bytes(data)

            source = described

        self.described = source

    def bytes_at(self, view, rva, size):

        for s in self.sections:

            offset = rva - s["virtual_address"]

            if 0 <= offset < s["raw_size"]:
                return view[s["name"]][offset:offset + size]

        return None

    def describe(self, rva, view=None):
        """
        Bytes that identify an address without using its position.
        """

        an = self.an

        image = an.image

        if rva is None or image.section_of(rva) is None:
            return b"U"

        imported = image.imports.get(rva)

        if imported:
            return b"I" + "!".join(imported).encode()

        f = an.function_at(rva)

        if f is not None and f.get("semantic_fingerprint"):
            return (
                b"F"
                + f["semantic_fingerprint"].encode()
                + struct.pack("<I", rva - f["start"])
            )

        if _is_code(image.section_of(rva)):
            return b"C"

        text = image.string_at(rva)

        if text:
            return b"S" + text[1].encode("utf-8", "replace")

        # Only the object itself: what follows a small object is
        # unrelated and differs from build to build
        targets = an.pointer_targets

        i = bisect.bisect_right(targets, rva)

        size = WINDOW

        if i < len(targets):
            size = min(size, targets[i] - rva)

        content = self.bytes_at(
            self.plain if view is None else view,
            rva,
            size,
        )

        if content is None:
            return b"Z"

        return b"D" + content


def _window_hashes(data, step):

    return [
        _digest(data[i:i + WINDOW])
        for i in range(0, len(data) - WINDOW + 1, step)
    ]


def _pack(obj):

    return base64.b64encode(
        zlib.compress(
            json.dumps(obj, separators=(",", ":")).encode(),
            9,
        )
    ).decode("ascii")


def _unpack(text):

    return json.loads(zlib.decompress(base64.b64decode(text)))


def build_record(an):
    """
    Description of the original image stored in the patch file.
    """

    image = an.image

    views = Views(an)

    sections = []

    for s in views.sections:

        name = s["name"]

        sections.append({
            "name": name,
            "virtual_address": s["virtual_address"],
            "size": s["raw_size"],
            "plain": base64.b64encode(
                b"".join(_window_hashes(views.plain[name], STEP))
            ).decode("ascii"),
            "described": base64.b64encode(
                b"".join(_window_hashes(views.described[name], STEP))
            ).decode("ascii"),
        })

    functions = []

    for f in an.functions:

        refs = []

        if f["first_index"] is not None:

            body = an.disassembly[f["section"]][
                f["first_index"]:f["end_index"]
            ]

            refs = [
                [i, ins["ref"]]
                for i, ins in enumerate(body)
                if ins["ref"] is not None
            ]

        functions.append([
            f["start"],
            f["end"],
            f["semantic_fingerprint"],
            f["instruction_count"] or 0,
            [an.functions[callee]["start"] for callee, _k in f["calls"]],
            refs,
        ])

    pointers = [
        [slot, image.pointer_at(slot)]
        for slot in image.reloc_slots
    ]

    return {
        "version": RECORD_VERSION,
        "window": WINDOW,
        "step": STEP,
        "hash_size": HASH_SIZE,
        "encoding": "zlib+base64 of JSON",
        "data": _pack({
            "sections": sections,
            "functions": functions,
            "pointers": pointers,
            "code_sections": [
                [s["name"], s["virtual_address"], s["raw_size"]]
                for s in image.sections.values()
                if _is_code(s)
            ],
        }),
    }


class AddressMap:
    """
    Translates RVAs of the original image into the target image.
    """

    def __init__(self, record, target_an):

        if (
            not record
            or record.get("version") != RECORD_VERSION
            or record.get("window") != WINDOW
            or record.get("step") != STEP
            or record.get("hash_size") != HASH_SIZE
        ):
            raise ValueError(
                "patch file has no usable address map; "
                "regenerate it with patchgen"
            )

        body = _unpack(record["data"])

        self.an = target_an

        self.image = target_an.image

        self.views = Views(target_an)

        #
        # Original side
        #

        self.o_functions = body["functions"]

        self.o_starts = [f[0] for f in self.o_functions]

        self.o_pointer = {
            slot: target
            for slot, target in body["pointers"]
            if target is not None
        }

        self.o_slots = sorted(self.o_pointer)

        # 8-byte cell of the original -> displacements known for it
        self._cells = {}

        # (original address, displacement) -> how often it was derived
        self._votes = {}

        # Addresses with no bytes in the file (uninitialized data):
        # original address -> {target address: times derived}
        self._bare = {}

        self.o_sections = []

        for s in body["sections"]:

            plain = base64.b64decode(s["plain"])
            described = base64.b64decode(s["described"])

            self.o_sections.append({
                "name": s["name"],
                "virtual_address": s["virtual_address"],
                "size": s["size"],
                "plain": [
                    plain[i:i + HASH_SIZE]
                    for i in range(0, len(plain), HASH_SIZE)
                ],
                "described": [
                    described[i:i + HASH_SIZE]
                    for i in range(0, len(described), HASH_SIZE)
                ],
            })

        self.o_code = body.get("code_sections", [])

        #
        # Results
        #

        # original function start -> (target start, method)
        self.functions = {}

        self._function_conflicts = set()

        # Runs of data that correspond: sorted [(o_start, o_end, delta, method)]
        self.runs = []

        self.runs_added = []

        self._run_keys = set()

        self._build()

    #
    # Original-side lookups
    #

    def _o_section(self, rva):

        for s in self.o_sections:

            if (
                s["virtual_address"]
                <= rva
                < s["virtual_address"] + s["size"]
            ):
                return s

        return None

    def _o_function(self, rva):

        i = bisect.bisect_right(self.o_starts, rva) - 1

        if i >= 0 and rva < self.o_functions[i][1]:
            return self.o_functions[i]

        return None

    def _t_section(self, rva):

        for s in self.views.sections:

            if (
                s["virtual_address"]
                <= rva
                < s["virtual_address"] + s["raw_size"]
            ):
                return s

        return None

    #
    # Construction
    #

    def _build(self):

        an = self.an

        t_functions = an.functions

        by_fp = {}

        for f in t_functions:

            if f.get("semantic_fingerprint"):
                by_fp.setdefault(
                    f["semantic_fingerprint"], []
                ).append(f)

        o_by_fp = {}

        for f in self.o_functions:

            if f[2]:
                o_by_fp.setdefault(f[2], []).append(f)

        self._t_by_start = {f["start"]: f for f in t_functions}

        self._o_by_start = {f[0]: f for f in self.o_functions}

        pending = []

        for fp, originals in o_by_fp.items():

            targets = by_fp.get(fp, [])

            if len(originals) == 1 and len(targets) == 1:

                if self._pair_function(
                    originals[0][0],
                    targets[0]["start"],
                    "identical_function",
                ):
                    pending.append(originals[0][0])

        self._window_anchors()

        #
        # Propagation to a fixed point
        #

        run_cursor = 0

        while True:

            progressed = False

            while pending:

                start = pending.pop()

                progressed = True

                for other in self._from_identical(start):
                    pending.append(other)

            new_runs = self.runs_added[run_cursor:]

            run_cursor = len(self.runs_added)

            for run in new_runs:

                progressed = True

                for other in self._from_run(run):
                    pending.append(other)

            if not progressed:

                added = self._neighbour_order()

                pending.extend(added)

                if not added and not self._bridge():
                    break

        self.runs.sort()

        self._run_starts = [r[0] for r in self.runs]

        # Longest run, to bound the backwards search in translate()
        self._longest = max(
            (r[1] - r[0] for r in self.runs),
            default=0,
        )

    def _pair_function(self, o_start, t_start, method):
        """
        True when this is a new pair.
        """

        if o_start in self._function_conflicts:
            return False

        known = self.functions.get(o_start)

        if known is not None:

            if known[0] != t_start:

                if (
                    _PRIORITY.index(method)
                    < _PRIORITY.index(known[1])
                ):
                    self.functions[o_start] = (t_start, method)
                    return True

                if (
                    _PRIORITY.index(method)
                    == _PRIORITY.index(known[1])
                ):
                    del self.functions[o_start]
                    self._function_conflicts.add(o_start)

            return False

        if o_start not in self._o_by_start:
            return False

        if t_start not in self._t_by_start:
            return False

        self.functions[o_start] = (t_start, method)

        return True

    def _is_identical(self, o_start):

        pair = self.functions.get(o_start)

        if pair is None:
            return False

        return (
            self._o_by_start[o_start][2] is not None
            and self._o_by_start[o_start][2]
            == self._t_by_start[pair[0]].get("semantic_fingerprint")
        )

    def _from_identical(self, o_start):
        """
        Pairs that follow from two functions with identical code:
        their callees in call order and the addresses they take.
        """

        if not self._is_identical(o_start):
            return []

        o = self._o_by_start[o_start]

        t = self._t_by_start[self.functions[o_start][0]]

        found = []

        t_calls = [
            self.an.functions[callee]["start"]
            for callee, _kind in t["calls"]
        ]

        if len(t_calls) == len(o[4]):

            for o_callee, t_callee in zip(o[4], t_calls):

                if self._pair_function(o_callee, t_callee, "call_order"):
                    found.append(o_callee)

        if t["first_index"] is None:
            return found

        body = self.an.disassembly[t["section"]][
            t["first_index"]:t["end_index"]
        ]

        for index, o_ref in o[5]:

            if index >= len(body):
                break

            t_ref = body[index]["ref"]

            if t_ref is None:
                continue

            found.extend(
                self._pair_address(o_ref, t_ref, "code_reference")
            )

        return found

    def _pair_address(self, o_rva, t_rva, method):
        """
        Record that two addresses correspond. Returns newly paired
        functions.
        """

        o_function = self._o_function(o_rva)

        if o_function is not None:

            if (
                o_function[0] == o_rva
                and t_rva in self._t_by_start
                and self._pair_function(
                    o_rva,
                    t_rva,
                    "pointer_table"
                    if method == "pointer"
                    else method,
                )
            ):
                return [o_rva]

            return []

        key = (o_rva, t_rva - o_rva)

        self._votes[key] = self._votes.get(key, 0) + 1

        if t_rva - o_rva in self._cells.get(o_rva >> 3, ()):
            return []

        o_section = self._o_section(o_rva)

        t_section = self._t_section(t_rva)

        if o_section is None or t_section is None:

            if (
                o_section is None
                and t_section is None
                and self.image.section_of(t_rva) is not None
            ):
                # Uninitialized data: nothing to compare, the
                # reference itself is the evidence
                seen = self._bare.setdefault(o_rva, {})

                seen[t_rva] = seen.get(t_rva, 0) + 1

            return []

        self._add_run(o_rva, o_rva + 1, t_rva - o_rva, method)

        self._extend(o_section, t_section, o_rva, t_rva)

        return []

    def _add_run(self, o_start, o_end, delta, method):

        key = (o_start, o_end, delta)

        if key in self._run_keys:
            return False

        self._run_keys.add(key)

        run = (o_start, o_end, delta, method)

        self.runs.append(run)

        self.runs_added.append(run)

        if o_end - o_start > 1:

            for cell in range((o_start + 7) >> 3, o_end >> 3):
                self._cells.setdefault(cell, set()).add(delta)

        return True

    def _extend(self, o_section, t_section, o_rva, t_rva):
        """
        Grow a matched address into a matched run, as far as the
        recorded window hashes agree with the target.
        """

        name = t_section["name"]

        t_plain = self.views.plain[name]

        t_base = t_section["virtual_address"]

        o_base = o_section["virtual_address"]

        hashes = o_section["plain"]

        delta = t_rva - o_rva

        # First window boundary at or after o_rva
        first = -(-(o_rva - o_base) // STEP)

        def same(k):

            if not 0 <= k < len(hashes):
                return False

            t_offset = o_base + k * STEP + delta - t_base

            if t_offset < 0 or t_offset + WINDOW > len(t_plain):
                return False

            window = t_plain[t_offset:t_offset + WINDOW]

            return _digest(window) == hashes[k]

        zero = _digest(bytes(WINDOW))

        hi = first

        while same(hi):

            hi += 1

            # Do not run through padding into unrelated data
            if hashes[hi - 1] == zero:
                break

        lo = first

        while same(lo - 1) and hashes[lo - 1] != zero:
            lo -= 1

        if hi > lo:

            self._add_run(
                o_base + lo * STEP,
                o_base + (hi - 1) * STEP + WINDOW,
                delta,
                "extended",
            )

    def _bridge(self):
        """
        Data between two runs is not unique enough to be an anchor of
        its own. Where its recorded hashes agree with the target at
        the displacement of the run before or after it, it corresponds
        too. Returns True when something was added.
        """

        runs = sorted(r for r in self.runs if r[1] - r[0] > 1)

        added = False

        zero = _digest(bytes(WINDOW))

        for s in self.o_sections:

            base = s["virtual_address"]

            hashes = s["plain"]

            inside = [
                r for r in runs
                if base <= r[0] < base + s["size"]
            ]

            if not inside:
                continue

            covered = bytearray(len(hashes))

            for start, end, _delta, _m in inside:

                first = -(-(start - base) // STEP)
                last = (end - WINDOW - base) // STEP

                for k in range(max(first, 0), min(last, len(hashes) - 1) + 1):
                    covered[k] = 1

            starts = [r[0] for r in inside]

            k = 0

            while k < len(hashes):

                if covered[k]:
                    k += 1
                    continue

                rva = base + k * STEP

                i = bisect.bisect_right(starts, rva)

                deltas = []

                if i > 0:
                    deltas.append(inside[i - 1][2])

                if i < len(inside) and inside[i][2] not in deltas:
                    deltas.append(inside[i][2])

                grown = False

                for delta in deltas:

                    j = k

                    while (
                        j < len(hashes)
                        and not covered[j]
                        and self._same(s, j, delta)
                    ):
                        j += 1

                    # All-zero stretches prove nothing by themselves
                    if j > k and any(
                        hashes[x] != zero for x in range(k, j)
                    ):

                        if self._add_run(
                            base + k * STEP,
                            base + (j - 1) * STEP + WINDOW,
                            delta,
                            "extended",
                        ):
                            added = True

                        for x in range(k, j):
                            covered[x] = 1

                        k = j

                        grown = True

                        break

                if not grown:
                    k += 1

        return added

    def _same(self, o_section, k, delta):
        """
        True when recorded window k of a section is found in the
        target at this displacement.
        """

        t_rva = o_section["virtual_address"] + k * STEP + delta

        t_section = self._t_section(t_rva)

        if t_section is None:
            return False

        data = self.views.plain[t_section["name"]]

        offset = t_rva - t_section["virtual_address"]

        if offset + WINDOW > len(data):
            return False

        return _digest(data[offset:offset + WINDOW]) == o_section["plain"][k]

    def _window_anchors(self):
        """
        Windows that occur exactly once in the original (among the
        recorded ones) and exactly once in the target (at any offset).
        """

        # Only the described view: a window whose pointers are blanked
        # looks like every other array of pointers. Windows without
        # pointers are the same in both views.
        for view in ("described",):

            wanted = {}

            for s in self.o_sections:

                for k, h in enumerate(s[view]):

                    rva = s["virtual_address"] + k * STEP

                    wanted[h] = None if h in wanted else rva

            wanted = {h: rva for h, rva in wanted.items() if rva is not None}

            found = {}

            t_view = getattr(self.views, view)

            for s in self.views.sections:

                data = t_view[s["name"]]

                base = s["virtual_address"]

                for i in range(len(data) - WINDOW + 1):

                    h = _digest(data[i:i + WINDOW])

                    if h in wanted:
                        found[h] = None if h in found else base + i

            pairs = sorted(
                (wanted[h], t_rva)
                for h, t_rva in found.items()
                if t_rva is not None
            )

            #
            # Merge consecutive windows with one displacement
            #

            start = end = delta = None

            for o_rva, t_rva in pairs:

                if delta == t_rva - o_rva and o_rva <= end:

                    end = o_rva + WINDOW
                    continue

                if delta is not None:
                    self._add_run(start, end, delta, "unique_window")

                start, end, delta = o_rva, o_rva + WINDOW, t_rva - o_rva

            if delta is not None:
                self._add_run(start, end, delta, "unique_window")

    def _from_run(self, run):
        """
        Matched pointer slots give matched pointees.
        """

        o_start, o_end, delta, _method = run

        found = []

        reloc = self.image.reloc_set

        lo = bisect.bisect_left(self.o_slots, o_start)
        hi = bisect.bisect_right(self.o_slots, o_end - 8)

        for o_slot in self.o_slots[lo:hi]:

            o_target = self.o_pointer[o_slot]

            t_slot = o_slot + delta

            if t_slot not in reloc:
                continue

            t_target = self.image.pointer_at(t_slot)

            if t_target is None:
                continue

            found.extend(
                self._pair_address(o_target, t_target, "pointer")
            )

        return found

    def _neighbour_order(self):
        """
        Unmatched functions lying between two matched neighbours, when
        both builds have the same number of them there.
        """

        matched = sorted(
            (o, t)
            for o, (t, _m) in self.functions.items()
        )

        t_starts = [f["start"] for f in self.an.functions]

        added = []

        for (o_a, t_a), (o_b, t_b) in zip(matched, matched[1:]):

            if t_b <= t_a:
                continue

            o_lo = bisect.bisect_right(self.o_starts, o_a)
            o_hi = bisect.bisect_left(self.o_starts, o_b)

            t_lo = bisect.bisect_right(t_starts, t_a)
            t_hi = bisect.bisect_left(t_starts, t_b)

            if o_hi - o_lo != t_hi - t_lo or o_hi == o_lo:
                continue

            for o_i, t_i in zip(range(o_lo, o_hi), range(t_lo, t_hi)):

                o = self.o_functions[o_i]

                t = self.an.functions[t_i]

                if o[0] in self.functions:
                    continue

                o_count = o[3]

                t_count = t.get("instruction_count") or 0

                if not o_count or not t_count:
                    continue

                if abs(o_count - t_count) > 0.25 * max(o_count, t_count):
                    continue

                if self._pair_function(
                    o[0], t["start"], "neighbour_order"
                ):
                    added.append(o[0])

        return added

    #
    # Queries
    #

    def original_pointees(self):
        """
        Sorted addresses of the original image that some relocated
        pointer refers to.
        """

        if not hasattr(self, "_o_pointees"):
            self._o_pointees = sorted(set(self.o_pointer.values()))

        return self._o_pointees

    def original_boundaries(self):
        """
        Sorted addresses of the original image's data that a pointer
        refers to: where data objects start. (Addresses taken by code
        are not used: they include fields in the middle of objects.)
        """

        if not hasattr(self, "_o_boundaries"):

            self._o_boundaries = [
                rva
                for rva in self.original_pointees()
                if self.is_data(rva)
            ]

        return self._o_boundaries

    def original_referrers(self, o_rva):
        """
        Pointer slots of the original image that refer to an address.
        """

        if not hasattr(self, "_o_referrers"):

            self._o_referrers = {}

            for slot, pointee in self.o_pointer.items():
                self._o_referrers.setdefault(pointee, []).append(slot)

        return self._o_referrers.get(o_rva, [])

    def is_data(self, o_rva):
        """
        True for an address inside the recorded data sections.
        """

        return self._o_section(o_rva) is not None

    def function(self, o_start):
        """
        (target start, method) of an original function, or None.
        """

        return self.functions.get(o_start)

    def _call_signatures(self):
        """
        Call signatures of the functions no rule matched, on both
        sides: ({signature: [original starts]},
                {signature: [target starts]}).

        The signature of a function is (the matched functions that
        call it, the matched functions it calls), both as sets of
        target function starts. Direct calls and tail calls only, as
        recorded by patchgen.build_call_graph.
        """

        if hasattr(self, "_signatures"):
            return self._signatures

        paired = {o: t for o, (t, _m) in self.functions.items()}

        images = set(paired.values())

        o_callers = {}

        for f in self.o_functions:

            for callee in set(f[4]):
                o_callers.setdefault(callee, set()).add(f[0])

        o_table = {}

        for f in self.o_functions:

            if f[0] in paired:
                continue

            signature = (
                frozenset(
                    paired[c]
                    for c in o_callers.get(f[0], ())
                    if c in paired
                ),
                frozenset(paired[c] for c in f[4] if c in paired),
            )

            o_table.setdefault(signature, []).append(f[0])

        t_functions = self.an.functions

        t_table = {}

        for f in t_functions:

            if f["start"] in images:
                continue

            signature = (
                frozenset(
                    t_functions[c]["start"]
                    for c in f.get("callers", ())
                    if t_functions[c]["start"] in images
                ),
                frozenset(
                    t_functions[c]["start"]
                    for c, _kind in f.get("calls", ())
                    if t_functions[c]["start"] in images
                ),
            )

            t_table.setdefault(signature, []).append(f["start"])

        self._signatures = (o_table, t_table)

        return self._signatures

    def function_by_calls(self, o_start):
        """
        Target start of an original function that no other rule
        matched, found by its place in the call graph, or None.

        The two correspond when the target function is called by the
        same matched functions and calls the same matched functions
        as the original one, these are at least MIN_CALL_RELATIONS
        functions, and no other unmatched function of either image
        has that signature. The function's own code is not looked at:
        this is for a function whose body changed too much for the
        other rules.
        """

        if o_start in self.functions or o_start not in self._o_by_start:
            return None

        o_table, t_table = self._call_signatures()

        for signature, originals in o_table.items():

            if o_start not in originals:
                continue

            targets = t_table.get(signature, [])

            if (
                len(originals) == 1
                and len(targets) == 1
                and len(signature[0]) + len(signature[1])
                >= MIN_CALL_RELATIONS
            ):
                return targets[0]

            return None

        return None

    def translate(self, o_rva, interpolate=True):
        """
        (target rva, method, score) or None.
        """

        f = self._o_function(o_rva)

        if f is not None:

            pair = self.functions.get(f[0])

            if pair is None:
                return None

            if self._is_identical(f[0]):
                return (
                    pair[0] + o_rva - f[0],
                    "identical_function",
                    SCORES["identical_function"],
                )

            if o_rva == f[0]:
                return (pair[0], pair[1], SCORES[pair[1]])

            return None

        if self._o_section(o_rva) is None:
            return self._translate_bare(o_rva)

        votes = {}

        i = bisect.bisect_right(self._run_starts, o_rva)

        j = i - 1

        while (
            j >= 0
            and self._run_starts[j] >= o_rva - self._longest
        ):

            start, end, delta, method = self.runs[j]

            if start <= o_rva < end:

                best = votes.get(delta)

                if (
                    best is None
                    or _PRIORITY.index(method) < _PRIORITY.index(best)
                ):
                    votes[delta] = method

            j -= 1

        if votes:

            ranked = sorted(
                votes.items(),
                key=lambda item: _PRIORITY.index(item[1]),
            )

            if (
                len(ranked) > 1
                and _PRIORITY.index(ranked[0][1])
                == _PRIORITY.index(ranked[1][1])
            ):

                tied = [
                    d for d, m in ranked if m == ranked[0][1]
                ]

                chosen = self._break_tie(o_rva, i, tied)

                if chosen is None:
                    return None

                ranked = [(chosen, ranked[0][1])]

            delta, method = ranked[0]

            return (o_rva + delta, method, SCORES[method])

        #
        # A field of an object whose start is matched (by a pointer
        # to it or by code) but whose contents differ in this build
        #

        section = self._o_section(o_rva)

        j = i - 1

        while j >= 0 and self._run_starts[j] >= o_rva - 0x100:

            start, end, delta, method = self.runs[j]

            if start >= section["virtual_address"]:

                deltas = {
                    r[2]
                    for r in self.runs[
                        bisect.bisect_left(self._run_starts, start):
                        bisect.bisect_right(self._run_starts, start)
                    ]
                }

                if len(deltas) == 1:
                    return (
                        o_rva + delta,
                        "object_offset",
                        SCORES["object_offset"],
                    )

                break

            j -= 1

        if not interpolate:
            return None

        return self._interpolate(o_rva, i)

    def _translate_bare(self, o_rva, reach=0x200):
        """
        An address in uninitialized data: where the code of identical
        functions (or a matched pointer) says it is, else at the same
        distance from the nearest such address before it.
        """

        def settled(seen):

            ranked = sorted(seen.items(), key=lambda item: -item[1])

            if len(ranked) == 1 or ranked[0][1] >= 2 * ranked[1][1]:
                return ranked[0][0]

            return None

        seen = self._bare.get(o_rva)

        if seen:

            t_rva = settled(seen)

            if t_rva is None:
                return None

            return (t_rva, "code_reference", SCORES["code_reference"])

        if not hasattr(self, "_bare_sorted"):
            self._bare_sorted = sorted(self._bare)

        k = bisect.bisect_right(self._bare_sorted, o_rva) - 1

        if k < 0 or o_rva - self._bare_sorted[k] > reach:
            return None

        base = self._bare_sorted[k]

        t_base = settled(self._bare[base])

        if t_base is None:
            return None

        return (
            t_base + o_rva - base,
            "object_offset",
            SCORES["object_offset"],
        )

    def _break_tie(self, o_rva, i, deltas, reach=0x1000):
        """
        Several displacements were derived for one address (an object
        that many pointers refer to collects wrong ones from look-alike
        tables). The one that the data around it moved by wins, else
        one derived at least twice as often as any other.
        """

        nearby = set()

        j = i - 1

        while j >= 0 and self._run_starts[j] >= o_rva - reach - self._longest:

            start, end, delta, _m = self.runs[j]

            if end - start > 1 and end >= o_rva - reach:
                nearby.add(delta)

            j -= 1

        j = i

        while j < len(self.runs) and self._run_starts[j] <= o_rva + reach:

            start, end, delta, _m = self.runs[j]

            if end - start > 1:
                nearby.add(delta)

            j += 1

        agreeing = [d for d in deltas if d in nearby]

        if len(agreeing) == 1:
            return agreeing[0]

        counted = sorted(
            ((self._votes.get((o_rva, d), 0), d) for d in deltas),
            reverse=True,
        )

        if counted[0][0] >= 2 * max(1, counted[1][0]):
            return counted[0][1]

        return None

    def _interpolate(self, o_rva, i, reach=0x2000):
        """
        Between two runs that moved by the same amount, an address
        moved by that amount too.
        """

        section = self._o_section(o_rva)

        lo = section["virtual_address"]
        hi = lo + section["size"]

        before = None

        j = i - 1

        while j >= 0 and self._run_starts[j] >= max(lo, o_rva - reach - self._longest):

            start, end, delta, method = self.runs[j]

            if o_rva - reach <= end <= o_rva and end - start > 1:

                if before is None or end > before[0]:
                    before = (end, delta)

            j -= 1

        after = None

        j = i

        while (
            j < len(self.runs)
            and self._run_starts[j] < min(hi, o_rva + reach)
        ):

            start, end, delta, method = self.runs[j]

            if end - start > 1:
                after = (start, delta)
                break

            j += 1

        if before and after and before[1] == after[1]:

            return (
                o_rva + before[1],
                "interpolated",
                SCORES["interpolated"],
            )

        return None

    def statistics(self):

        methods = {}

        for _t, method in self.functions.values():
            methods[method] = methods.get(method, 0) + 1

        covered = 0

        end = 0

        for start, stop, _d, _m in self.runs:

            if stop > end:
                covered += stop - max(start, end)
                end = stop

        total = sum(s["size"] for s in self.o_sections)

        return {
            "functions": len(self.o_functions),
            "functions_matched": len(self.functions),
            "function_methods": methods,
            "data_bytes": total,
            "data_bytes_matched": covered,
        }
