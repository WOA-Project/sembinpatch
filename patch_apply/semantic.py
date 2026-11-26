# semantic.py
#
# Finds where each patch belongs in a target binary that is not the
# one the patch was generated from (PA-01 to PA-11).
#
# The target is analyzed with the same code patchgen uses, so that
# fingerprints computed here are comparable with the ones stored in
# the patch file.

from __future__ import annotations

import difflib
import itertools
import os
import re
import sys

import arm64
import registers

from constants import (
    ANCHOR_SCORE,
    CALL_GRAPH_SCORE,
    CALL_SIGNATURE_SCORE,
    CODE_REFERENCE_SCORE,
    CONTEXT_SCORES,
    DATA_CONTEXT_SCORES,
    FUNCTION_FINGERPRINT_SCORE,
    MATCHED_FUNCTION_SCORE,
    OBJECT_MEMBER_SCORE,
    OBJECT_OFFSET_SCORE,
    OBJECT_SIGNATURE_SCORE,
    REFERRER_SCORE,
    MAX_CANDIDATES,
    POINTEE_SCORE,
    ONE_SIDED_CONTEXT_FACTOR,
    RELOCATION_ANCHOR_SCORE,
    STRING_ANCHOR_SCORE,
    WEAK_DATA_CONTEXT_FACTOR,
)

from exceptions import (
    PatchApplyError,
    PatchLoadError,
)

from patchmodel import (
    Candidate,
    DataPatch,
    Resolution,
    ResolutionStatus,
)

from validator import (
    PatchValidator,
    combine_confidence,
)


def _load_patchgen():

    try:
        import patchgen
        return patchgen
    except ImportError:
        pass

    directory = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        os.pardir,
        "patch_gen",
    )

    sys.path.insert(0, directory)

    try:
        import patchgen
    except ImportError as e:
        raise PatchLoadError(
            f"Semantic patching needs patchgen.py "
            f"(looked in {os.path.normpath(directory)}) "
            f"and its dependencies pefile and capstone: {e}"
        ) from e

    return patchgen


pg = _load_patchgen()

pg.VERBOSE = False

import addrmap  # noqa: E402  (lives next to patchgen)
import graphid  # noqa: E402


# How many pointers deep an object's identity is followed
SIGNATURE_DEPTH = 4

# Evidence accepted for an object smaller than a matching window
SMALL_OBJECT_EVIDENCE = frozenset({
    "address_map_referrer",
    "address_map_object_signature",
    "address_map_pointer",
    "address_map_code_reference",
    "code_reference",
    "pointee",
})


_DISPLACEMENT_RE = re.compile(
    r"(\[[^\]]*?)#-?(?:0X[0-9A-F]+|\d+)(\])"
)


_IMMEDIATE_RE = re.compile(r"#-?(?:0X[0-9A-F]+|\d+)")


# A data address the address map places with a score below this is
# checked against the functions that refer to it, which have to refer
# to an address within this distance
REFERRER_CHECK_BELOW = 0.9
REFERRER_CHECK_REACH = 0x40


# A place is the block's only when its neighbourhood agrees with the
# recorded one by this many instructions more than at any other place
# of the function
ALIGNMENT_LEAD = 4

# Neighbours recorded for a block that have to be there on each side
# before a place is compared to the letter
ALIGNMENT_NEAREST = 4

# Functions longer than this are not aligned (data taken for code)
ALIGNMENT_FUNCTION_LIMIT = 3000

# Instructions the function may have gained on each side of a block
ALIGNMENT_SLACK = 32

# Instructions changed, added or removed at one spot that the count of
# agreeing neighbours steps over, what each such spot costs, the equal
# instructions that have to follow it, and the loss at which the count
# stops
ALIGNMENT_EDIT = 16
ALIGNMENT_EDIT_COST = 5
ALIGNMENT_RESYNC = 3
ALIGNMENT_DROP = 20

# Places of a function compared with a candidate, by each cheap count
ALIGNMENT_RIVALS = 6

# A block of a function without a counterpart is placed by its
# neighbourhood alone where this many recorded neighbours are found
# again, with this lead over every other place
ORPHAN_MINIMUM = 24
ORPHAN_LEAD = 12

# A place this near to another is the same neighbourhood seen shifted
ALIGNMENT_NEAR = 16


def _extension(recorded, found):
    """
    How far two sequences agree from their first elements on: the
    number of equal elements, less ALIGNMENT_EDIT_COST (and a quarter
    of the elements stepped over) for every place where elements
    were changed, added or removed (at most
    ALIGNMENT_EDIT of them, followed by ALIGNMENT_RESYNC equal ones).
    The best value reached; the count stops where the sequences stop
    having anything in common.

    Unlike a free alignment, this follows the code outwards from one
    place, so a look-alike stretch further away does not count.
    """

    i = j = 0

    score = best = 0

    while i < len(recorded) and j < len(found):

        if recorded[i] == found[j]:

            score += 1
            i += 1
            j += 1

            best = max(best, score)

            continue

        step = None

        for total in range(1, 2 * ALIGNMENT_EDIT + 1):

            for di in range(
                max(0, total - ALIGNMENT_EDIT),
                min(total, ALIGNMENT_EDIT) + 1,
            ):

                dj = total - di

                a = recorded[i + di:i + di + ALIGNMENT_RESYNC]

                if (
                    len(a) == ALIGNMENT_RESYNC
                    and a == found[j + dj:j + dj + ALIGNMENT_RESYNC]
                ):
                    step = (di, dj)
                    break

            if step:
                break

        if step is None:
            break

        # The longer the stretch stepped over, the more it costs
        score -= ALIGNMENT_EDIT_COST + (step[0] + step[1]) // 4

        if score < best - ALIGNMENT_DROP:
            break

        i += step[0]
        j += step[1]

    return best


def loosen(canonical: str) -> str:
    """
    Canonical instruction text with the displacement of a memory
    operand blanked: the offset of a global or of a structure field
    may differ from build to build.
    """

    return _DISPLACEMENT_RE.sub(lambda m: m.group(1) + "#D" + m.group(2), canonical)


def find_occurrences(
    haystack: bytes,
    before: bytes,
    middle,
    after: bytes,
    limit: int = MAX_CANDIDATES,
) -> list[int]:
    """
    Offsets of 'middle' wherever before + middle + after occurs.
    middle is the exact bytes, or a length meaning "any bytes".
    At most limit + 1 offsets are returned.
    """

    if isinstance(middle, int):
        middle_pattern = b"(?s:.{%d})" % middle
    else:
        middle_pattern = re.escape(middle)

    if before:

        pattern = (
            re.escape(before[:1])
            + b"(?="
            + re.escape(before[1:])
            + middle_pattern
            + re.escape(after)
            + b")"
        )

    else:

        pattern = (
            b"(?="
            + middle_pattern
            + re.escape(after)
            + b")"
        )

    return [
        match.start() + len(before)
        for match in itertools.islice(
            re.finditer(pattern, haystack),
            limit + 1,
        )
    ]


class TargetAnalysis:
    """
    PA-01. Function map, disassembly, call graph and reference tables
    of the binary being patched.
    """

    def __init__(
        self,
        data: bytes,
        address_map: dict | None = None,
        graph_identity: dict | None = None,
    ):

        import pefile

        self.data = bytes(data)

        # addrmap.AddressMap, when the patch file describes the
        # original image
        self.map = None

        # graphid.Resolver, when the patch file holds the identities
        # of its data objects in the pointer graph
        self.graph = None

        # original RVA -> why resolve_address refused it
        self.conflicts = {}

        try:
            pe = pefile.PE(data=self.data)
        except pefile.PEFormatError as e:
            raise PatchApplyError(
                f"Cannot parse target PE: {e}"
            ) from e

        if pe.FILE_HEADER.Machine != pg.IMAGE_FILE_MACHINE_ARM64:
            raise PatchApplyError(
                f"Target is not an ARM64 image "
                f"(machine 0x{pe.FILE_HEADER.Machine:x})"
            )

        sections = pg.build_section_map(pe)

        self.image = pg.Image(pe, self.data, sections)

        functions = pg.build_function_map(
            pe,
            self.data,
            sections,
        )

        starts = {f["start"] for f in functions}

        disassembly = {}

        for name, section in sections.items():

            if not pg.is_code_section(section):
                continue

            disassembly[name] = pg.disassemble_section(
                self.data,
                section,
                starts,
            )

            pg.assign_functions(disassembly[name], functions)

        pg.build_call_graph(disassembly, functions)

        self.an = pg.Analysis(self.image, functions, disassembly)

        self.functions = functions

        self.by_semantic = self._group("semantic_fingerprint")
        self.by_bytes = self._group("bytes_fingerprint")
        self.by_call_graph = self._group("call_graph_hash")

        self.imports = {
            (dll.lower(), name): rva
            for rva, (dll, name) in self.image.imports.items()
        }

        self._masked = {}

        self._signature_cache = {}

        self._boundary_cache = None

        self._shape_cache = {}
        self._boundary_set = set()

        if address_map:

            try:
                self.map = addrmap.AddressMap(address_map, self.an)
            except ValueError as e:
                raise PatchLoadError(str(e)) from e

        if graph_identity:

            try:
                self.graph = graphid.Resolver(graph_identity, self.an)
            except ValueError:
                # Written by another version of graphid: as if absent
                self.graph = None

    def graph_location(self, o_rva):
        """
        Where the pointer graph alone puts an address of the original
        image (independent of the address map), or None.
        """

        if self.graph is None or o_rva is None:
            return None

        return self.graph.resolve(o_rva)

    def graph_explanation(self, o_rva):

        if self.graph is None or o_rva is None:
            return ""

        return self.graph.explain(o_rva)

    def translate(self, rva, interpolate=True):
        """
        (rva in the target, method, score) of an original RVA, or None.
        """

        if self.map is None or rva is None:
            return None

        return self.map.translate(rva, interpolate)

    def original_object(self, o_rva):
        """
        (start, end) of the data object of the original image that
        holds an address: from the last address at or before it that a
        pointer refers to, to the next one. None when unknown.
        """

        import bisect

        if self.map is None or o_rva is None:
            return None

        if not self.map.is_data(o_rva):
            return None

        pointees = self.map.original_pointees()

        i = bisect.bisect_right(pointees, o_rva) - 1

        if i < 0 or i + 1 >= len(pointees):
            return None

        return pointees[i], pointees[i + 1]

    def is_small_object(self, o_rva):
        """
        True for an address in an object that is shorter than a
        matching window and holds a pointer: a one-element list, a
        {count, pointer} record. Many of those look alike, and the
        bytes around them belong to something else.
        """

        import bisect

        extent = self.original_object(o_rva)

        if extent is None or extent[1] - extent[0] >= addrmap.WINDOW:
            return False

        slots = self.map.o_slots

        i = bisect.bisect_left(slots, extent[0])

        return i < len(slots) and slots[i] < extent[1]

    def locations_by_referrers(self, o_rva):
        """
        Where the pointers that referred to an object in the original
        image point in this build, the referring slots having been
        found by the signature of the objects they are in. Sorted
        distinct RVAs, adjusted to o_rva's offset in its object.
        """

        extent = self.original_object(o_rva)

        # Only for the start of an object, or for an object too small
        # to change inside: further into a larger one, the same offset
        # need not be the same field any more
        if extent is None or (
            o_rva != extent[0]
            and extent[1] - extent[0] >= addrmap.WINDOW
        ):
            return []

        start = extent[0]

        found = set()

        for slot in self.map.original_referrers(start):

            # The referring slot's own object, identified by all its
            # other pointers
            here = self.object_by_signature(slot, unknown=slot)

            if here is None or here not in self.image.reloc_set:
                # Every referrer has to be accounted for
                return []

            found.add(self.image.pointer_at(here) + (o_rva - start))

        return sorted(found)

    def same_shape(self, o_rva, t_rva, depth=0):
        """
        True when the object at t_rva in this build can be the object
        at o_rva of the original: pointers at the same offsets, each
        leading to what the original's pointer leads to. A pointee is
        "the same" when it was identified outright, or, failing that,
        when it has the same shape in turn (three levels down at
        most). At least one pointer underneath must have been
        identified outright; shape alone proves nothing.
        """

        return self._same_shape(o_rva, t_rva, depth) is True

    def _same_shape(self, o_rva, t_rva, depth):
        """
        True: same, with something identified outright underneath.
        None: nothing contradicts, but nothing was identified either.
        False: different.
        """

        import bisect

        # With the depth: an answer found with fewer levels left to
        # look into is not the answer of a search from the top, and
        # must not be handed to one (it made the result depend on
        # the order of the questions)
        key = (o_rva, t_rva, depth)

        if key in self._shape_cache:
            return self._shape_cache[key]

        # Assume "no contradiction" while inside a cycle
        self._shape_cache[key] = None

        result = self._compare_shape(o_rva, t_rva, depth)

        self._shape_cache[key] = result

        return result

    def _compare_shape(self, o_rva, t_rva, depth):

        import bisect

        starts = self.map.original_boundaries()

        i = bisect.bisect_right(starts, o_rva) - 1

        if not 0 <= i < len(starts) - 1:
            return False

        start, end = starts[i], starts[i + 1]

        if end - start > 0x1000:
            return False

        first = t_rva - (o_rva - start)

        slots = self.map.o_slots

        own = slots[
            bisect.bisect_left(slots, start):
            bisect.bisect_left(slots, end)
        ]

        image = self.image

        lo = bisect.bisect_left(image.reloc_slots, first)
        hi = bisect.bisect_left(image.reloc_slots, first + (end - start))

        if [x - first for x in image.reloc_slots[lo:hi]] != [
            x - start for x in own
        ]:
            return False

        if not own:
            # Nothing to follow
            return None

        proven = False

        for slot in own:

            pointee = self.map.o_pointer[slot]

            actual = image.pointer_at(first + slot - start)

            expected = None

            if self.map.is_data(pointee):

                expected = self.object_by_signature(pointee)

                if expected is None and not self._has_pointers(pointee):

                    mapped = self.translate(pointee, interpolate=False)

                    if mapped is not None and mapped[1] in (
                        "unique_window",
                        "code_reference",
                        "extended",
                    ):
                        expected = mapped[0]

            else:

                mapped = self.translate(pointee, interpolate=False)

                if mapped is not None:
                    expected = mapped[0]

            if expected is not None:

                if expected != actual:
                    return False

                proven = True

                continue

            if depth >= 3:
                # Too deep to tell
                continue

            below = self._same_shape(pointee, actual, depth + 1)

            if below is False:
                return False

            if below is True:
                proven = True

        return True if proven else None

    def _has_pointers(self, o_rva):
        """
        True when the original object holding an address contains a
        relocated pointer.
        """

        import bisect

        if not self.map.is_data(o_rva):
            # Uninitialized data holds nothing
            return False

        starts = self.map.original_boundaries()

        i = bisect.bisect_right(starts, o_rva) - 1

        if not 0 <= i < len(starts) - 1:
            return True

        slots = self.map.o_slots

        j = bisect.bisect_left(slots, starts[i])

        return j < len(slots) and slots[j] < starts[i + 1]

    def _boundaries(self):
        """
        Sorted addresses of this build that a pointer refers to: where
        data objects start.
        """

        if self._boundary_cache is None:

            # Only what pointers refer to. Addresses taken by code
            # also include fields in the middle of objects, which
            # would cut an array of pointers into look-alike pieces.
            self._boundary_cache = list(self.an.pointer_targets)

            self._boundary_set = set(self._boundary_cache)

        return self._boundary_cache

    def object_by_signature(
        self,
        o_rva,
        minimum=3,
        depth=0,
        twins=False,
        unknown=None,
    ):
        """
        unknown: one pointer slot of the object (an original RVA) that
        is the thing being looked for and is therefore not compared.
        All the others still must be, and exactly one object must fit.


        Where an address inside a pointer-carrying object of the
        original image is in this build, when the linker may have put
        the object anywhere.

        The object runs from the last address at or before o_rva that
        a pointer refers to, to the next such address. It is recognized as the one object of the same length
        here in which every pointer slot refers to the same thing, at
        the same offset, as in the original.

        Every pointer of the object must have been compared: an object
        that differs from a look-alike only in a pointer that could not
        be followed must not be accepted. An object with three or more
        pointers, or with two, qualifies; one with a single pointer
        only when nothing else refers to what it points to, in both
        builds.

        twins: byte-identical copies of a single-pointer record are
        acceptable; the lowest one is returned.

        What a slot refers to may itself only be findable this way,
        so the search goes two levels down.
        """

        import bisect

        if self.map is None:
            return None

        # With the depth, for the same reason as in _same_shape
        key = (o_rva, minimum, twins, unknown, depth)

        cached = self._signature_cache.get(key, False)

        if cached is not False:
            return cached

        # Guards against cycles of objects pointing at each other
        self._signature_cache[key] = None

        result = self._object_by_signature(
            o_rva, minimum, depth, twins, unknown
        )

        self._signature_cache[key] = result

        return result

    def _object_by_signature(self, o_rva, minimum, depth, twins, unknown):

        import bisect

        o_pointer = self.map.o_pointer

        starts = self.map.original_boundaries()

        i = bisect.bisect_right(starts, o_rva) - 1

        if not 0 <= i < len(starts) - 1:
            return None

        start, end = starts[i], starts[i + 1]

        if end - start > 0x1000:
            return None

        slots = self.map.o_slots

        own = slots[
            bisect.bisect_left(slots, start):
            bisect.bisect_left(slots, end)
        ]

        if not own:
            return None

        signature = []

        # Pointers that could not be followed
        missing = 0

        for slot in own:

            if slot == unknown:
                continue

            pointee = o_pointer[slot]

            found = None

            if self.map.is_data(pointee):

                if depth < SIGNATURE_DEPTH:
                    found = self.object_by_signature(
                        pointee, minimum, depth + 1
                    )

                if found is None and not self.is_small_object(pointee):

                    # Only a location the address map verified by
                    # content (or took from identical code) counts
                    # here, not one it derived from other pointers
                    mapped = self.translate(pointee, interpolate=False)

                    trusted = ("unique_window", "code_reference")

                    if not self._has_pointers(pointee):

                        # A string or plain data: also when it was
                        # matched as part of a longer identical run
                        trusted += ("extended",)

                    if mapped is not None and mapped[1] in trusted:
                        found = mapped[0]

            else:

                mapped = self.translate(pointee, interpolate=False)

                if mapped is not None:
                    found = mapped[0]

            if found is None:
                missing += 1
                continue

            signature.append((slot - start, found, pointee))

        if not signature:
            return None

        refs = self.an.pointer_refs

        #
        # A pointer to something that nothing else refers to, in
        # either build (typically the object's name), pins the object
        # down by itself: no look-alike can have it.
        #

        pinned = any(
            len(self.map.original_referrers(pointee)) == 1
            and len(refs.get(found, [])) == 1
            for _offset, found, pointee in signature
        )

        if missing and not (pinned and unknown is not None):
            # A pointer that cannot be compared, in an object that
            # may have look-alikes. Tolerated only when looking for
            # the owner of something (the result is then checked
            # against what the owner's slot points to).
            return None

        copies = False

        if unknown is not None and len(signature) < 2 and not pinned:

            # With one pointer left out, a single remaining one says
            # too little
            return None

        if len(signature) == 1 and minimum > 1 and not pinned:

            _offset, found, pointee = signature[0]

            before = len(self.map.original_referrers(pointee))

            here = len(refs.get(found, []))

            if before != here:
                return None

            # Several objects refer to it: acceptable if only one has
            # this shape, or (twins) if they are identical copies
            copies = before != 1

        boundaries = self._boundaries()

        image = self.image

        offset0, pointee0, _o = signature[0]

        exact = []

        same_length = []

        for candidate in refs.get(pointee0, []):

            first = candidate - offset0

            if first not in self._boundary_set:
                continue

            # The same pointers, and no others
            lo = bisect.bisect_left(image.reloc_slots, first)
            hi = bisect.bisect_left(image.reloc_slots, first + (end - start))

            if hi - lo != len(own):
                continue

            if all(
                image.pointer_at(first + distance) == expected
                and first + distance in image.reloc_set
                for distance, expected, _o in signature
            ):

                exact.append(first)

                j = bisect.bisect_right(boundaries, first)

                if (
                    j < len(boundaries)
                    and boundaries[j] == first + (end - start)
                ):
                    same_length.append(first)

        # A short array is the prefix of a longer one: among several
        # fitting objects, the one that ends where the original did
        if len(exact) > 1 and len(same_length) == 1 and not copies:
            exact = same_length

        if len(exact) == 1:
            # Also when something else refers to the same thing: it
            # is then not an object of this shape
            return exact[0] + (o_rva - start)

        if copies and twins and len(exact) > 1:

            #
            # Identical copies of one record ({1, same pointer}). Which
            # copy a NEW pointer refers to makes no difference, as long
            # as they really are the same byte for byte.
            #

            contents = {
                self._bytes_at(first, end - start)
                for first in exact
            }

            if len(contents) == 1 and None not in contents:
                return min(exact) + (o_rva - start)

        return None

    def _bytes_at(self, rva, size):

        offset = self.image.offset_of(rva)

        if offset is None:
            return None

        return self.data[offset:offset + size]

    def object_end(self, start, limit=0x1000):
        """
        End of the data object starting at an address: the next
        address that a pointer or an instruction refers to.
        """

        import bisect

        end = start + limit

        for targets in (
            self.an.pointer_targets,
            self.an.code_ref_targets,
        ):

            i = bisect.bisect_right(targets, start)

            if i < len(targets):
                end = min(end, targets[i])

        return end

    def _group(self, field):

        table = {}

        for f in self.functions:

            if f.get(field) is not None:
                table.setdefault(f[field], []).append(f)

        return table

    def instruction_at(self, rva):

        location = self.an.code.by_rva.get(rva)

        if location is None:
            return None

        name, index = location

        return self.an.disassembly[name][index]

    def section_data(self, name):

        return pg.section_bytes(
            self.data,
            self.image.sections[name],
        )

    def masked_section(self, name):

        if name not in self._masked:

            self._masked[name] = pg.mask_relocations(
                self.image,
                self.image.sections[name],
            )

        return self._masked[name]

    #
    # Finding described addresses
    #

    def find_function(self, fingerprint):
        """
        The single function with this semantic fingerprint, or None.
        """

        matches = self.by_semantic.get(fingerprint, [])

        if len(matches) == 1:
            return matches[0]

        return None

    def resolve_function_reference(self, reference):
        """
        RVA of 'function F + offset', F identified by fingerprint.
        """

        f = self.find_function(
            reference.get("function_semantic_fingerprint")
        )

        if f is None:
            return None

        rva = f["start"] + int(reference["function_offset"], 16)

        if rva >= f["end"]:
            return None

        return rva

    def find_string(self, section, text, encoding):
        """
        RVA of a string that occurs exactly once in a section.
        """

        if section not in self.image.sections:
            return None

        positions = find_occurrences(
            self.section_data(section),
            b"",
            text.encode(encoding),
            b"",
            limit=1,
        )

        if len(positions) != 1:
            return None

        return (
            self.image.sections[section]["virtual_address"]
            + positions[0]
        )

    def _address_taken_at(self, reference):
        """
        The address that the instruction at 'function F + offset'
        refers to.
        """

        rva = self.resolve_function_reference(reference)

        if rva is None:
            return None

        ins = self.instruction_at(rva)

        if ins is None:
            return None

        return ins["ref"]

    def resolve_address(self, description, equivalent=False):
        """
        Find, in the target, an address that patchgen described in the
        original image. Returns (rva, method) or None.

        Data is looked up twice, by two methods that share nothing:
        the rules below, and its identity in the pointer graph. The
        graph fills in what the rules cannot find; when both answer
        and disagree, there is no answer (see self.conflicts).
        """

        if not description:
            return None

        found = self._resolve_address(description, equivalent)

        if description.get("kind") != "data":
            return found

        recorded = description.get("rva")

        if isinstance(recorded, str):
            recorded = int(recorded, 16)

        by_graph = self.graph_location(recorded)

        if by_graph is None:
            return found

        if found is None:
            return (by_graph, "graph_identity")

        if found[0] == by_graph:
            return found

        if equivalent and found[1] == "object_signature_copy":

            # One of several identical copies was acceptable; the
            # graph names the very one
            return (by_graph, "graph_identity")

        #
        # Two answers. The address map is a third opinion, formed
        # from the object's own surroundings and from who points to
        # it, not from what its pointers lead to. Two against one
        # settles it; anything else is refused.
        #

        mapped = self.translate(recorded, interpolate=False)

        if (
            mapped is not None
            and mapped[0] == by_graph
            and found[1].startswith(("object_signature", "referrer"))
        ):
            return (by_graph, "graph_identity_and_" + mapped[1])

        self.conflicts[recorded] = (
            f"two independent methods disagree: {found[1]} gives "
            f"0x{found[0]:x}, the pointer graph gives 0x{by_graph:x}"
        )

        return None

    def _resolve_address(self, description, equivalent=False):

        if not description:
            return None

        kind = description.get("kind")

        recorded = description.get("rva")

        if isinstance(recorded, str):
            recorded = int(recorded, 16)

        if kind == "data" and recorded is not None:

            # An object made of pointers is identified most reliably
            # by what all its pointers refer to
            found = self.object_by_signature(recorded)

            if found is not None:
                return (found, "object_signature")

            if equivalent:

                # For something a new pointer will refer to, any of
                # several byte-identical copies will do
                found = self.object_by_signature(recorded, twins=True)

                if found is not None:
                    return (found, "object_signature_copy")

            places = self.locations_by_referrers(recorded)

            if len(places) == 1:
                return (places[0], "referrer")

            if self._has_pointers(recorded):

                #
                # An object with pointers that could not be identified
                # outright. Where the address map puts it is accepted
                # only if the object there has the same shape and all
                # its pointers lead to the same things.
                #

                mapped = self.translate(recorded, interpolate=False)

                if mapped is None:
                    return None

                if self.same_shape(recorded, mapped[0]):
                    return (mapped[0], "verified_" + mapped[1])

                # A window inside a large enough object was compared
                # by content, pointees included
                if (
                    mapped[1] in ("unique_window", "code_reference")
                    and not self.is_small_object(recorded)
                ):
                    return (mapped[0], "address_map_" + mapped[1])

                return None

        if kind != "import":

            mapped = self.translate(recorded, interpolate=False)

            if mapped is not None:

                checked = self._checked_by_referrers(description, mapped)

                if checked is not None:
                    return checked

                # The code that refers to it says otherwise
                return None

        found = self._resolve_described(description, kind)

        if (
            found is None
            and kind != "import"
            and not self.is_small_object(recorded)
        ):

            mapped = self.translate(recorded)

            if mapped is not None:
                return self._checked_by_referrers(description, mapped)

        return found

    def _checked_by_referrers(self, description, mapped):
        """
        (rva, method) for a data address the address map placed with
        little certainty (by its offset from a neighbour, not by its
        own content or by code that refers to it), after asking the
        functions that referred to it in the original: their
        counterparts in this build have to refer to the same place.
        Where they refer to another address next to it instead (a
        variable was added in between), that address is taken when
        there is one answer, and None returned when there is none.

        Anything else is returned as the map gave it.
        """

        rva, method, score = mapped

        answer = (rva, "address_map_" + method)

        referrers = description.get("referenced_by") or []

        if (
            description.get("kind") != "data"
            or score >= REFERRER_CHECK_BELOW
            or not referrers
            or self.map is None
        ):
            return answer

        at_offset = set()
        nearby = set()

        for referrer in referrers:

            pair = self.map.function(
                int(referrer["function_start_rva"], 16)
            )

            f = self.an.function_at(pair[0]) if pair else None

            if f is None or f["first_index"] is None:
                continue

            for ins in self.an.disassembly[f["section"]][
                f["first_index"]:f["end_index"]
            ]:

                ref = ins["ref"]

                if ref is None or abs(ref - rva) > REFERRER_CHECK_REACH:
                    continue

                nearby.add(ref)

                if ins["rva"] - f["start"] == int(
                    referrer["function_offset"], 16
                ):
                    at_offset.add(ref)

        if rva in nearby or not nearby:
            return answer

        for found in (at_offset, nearby):

            if len(found) == 1:
                return (next(iter(found)), "referring_function")

        return None

    def _resolve_code_by_context(self, description):
        """
        An instruction of a function whose code is not identical in
        this build: found by itself and its neighbours, first inside
        the function matched to its own, then anywhere.
        """

        canonical = description.get("canonical")

        if canonical is None:
            return None

        before = description.get("context_before") or []
        after = description.get("context_after") or []

        an = self.an

        code = an.code

        matched = None

        if self.map is not None and description.get("function_start_rva"):

            pair = self.map.function(
                int(description["function_start_rva"], 16)
            )

            if pair is not None:
                matched = an.function_at(pair[0])

        positions = code.by_key["canonical"].get(canonical, [])

        for scope, radii in ((matched, (10, 6, 4, 2)), (None, (10, 6))):

            if scope is None and matched is not None:
                # Do not look outside a function that was identified
                break

            for radius in radii:

                hits = []

                for name, index in positions:

                    rva = an.disassembly[name][index]["rva"]

                    if scope is not None and not (
                        scope["start"] <= rva < scope["end"]
                    ):
                        continue

                    cbefore, cafter = code.window(
                        name, index, radius, "canonical"
                    )

                    if (
                        cbefore == before[-radius:]
                        and cafter == after[:radius]
                    ):
                        hits.append(rva)

                if len(hits) == 1:
                    return (hits[0], f"code_context_{radius}")

                if len(hits) > 1:
                    break

        if matched is None or matched["first_index"] is None:
            return None

        #
        # Same, allowing memory displacements to differ
        #

        body = an.disassembly[matched["section"]][
            matched["first_index"]:matched["end_index"]
        ]

        texts = [loosen(ins["canonical"]) for ins in body]

        for radius in (10, 6, 4):

            wanted = (
                [loosen(t) for t in before[-radius:]]
                + [loosen(canonical)]
                + [loosen(t) for t in after[:radius]]
            )

            lead = len(before[-radius:])

            hits = [
                body[i + lead]["rva"]
                for i in range(len(texts) - len(wanted) + 1)
                if texts[i:i + len(wanted)] == wanted
            ]

            if len(hits) == 1:
                return (hits[0], f"loose_code_context_{radius}")

            if len(hits) > 1:
                break

        return None

    def _resolve_described(self, description, kind):

        if kind in ("function", "code"):

            rva = self.resolve_function_reference(description)

            if rva is not None:
                return (rva, "function_fingerprint")

            return self._resolve_code_by_context(description)

        if kind == "import":

            rva = self.imports.get((
                description["dll"].lower(),
                description["name"],
            ))

            if rva is not None:
                return (rva, "import")

            return None

        if kind == "string":

            rva = self.find_string(
                description["section"],
                description["string"],
                description["encoding"],
            )

            if rva is not None:
                return (rva, "string")

            return None

        if kind == "data":

            #
            # Functions that take exactly this address
            #

            found = {
                self._address_taken_at(reference)
                for reference in description.get("referenced_by", [])
            }

            found.discard(None)

            if len(found) == 1:
                return (found.pop(), "code_reference")

            if len(found) > 1:
                return None

            #
            # Nearest address that some function takes, plus a delta
            #

            anchor = description.get("anchor")

            if anchor:

                found = {
                    self._address_taken_at(reference)
                    for reference in anchor.get("referenced_by", [])
                }

                found.discard(None)

                if len(found) == 1:
                    return (
                        found.pop() + anchor["delta"],
                        "code_reference_delta",
                    )

        return None


class SemanticResolver:
    """
    Scores candidate locations for each patch and selects one
    (PA-02 to PA-11).
    """

    def __init__(
        self,
        target: TargetAnalysis,
        validator: PatchValidator | None = None,
    ):
        self.target = target
        self.validator = validator or PatchValidator()

        # (section, function bounds) -> strings it refers to
        self._strings_cache = {}
        self._shapes_cache = {}
        self._interval_cache = {}
        self._agreement_cache = {}
        self._field_stand_ins = []
        self._shape_index = None
        self._orphan_cache = {}
        self._paired_targets = None

    @staticmethod
    def _candidate(rva, items):

        return Candidate(
            rva=rva,
            confidence=combine_confidence(
                [score / sharing for score, _m, sharing in items]
            ),
            methods=[method for _s, method, _n in items],
            evidence=list(items),
        )

    def _select(self, candidates):
        """
        validator.select, plus two ways out of an ambiguity that only
        position can settle.

        Identical copies of a table or of a code sequence can only be
        told apart by where they are. A candidate wins over its
        look-alikes when it is the only one that
        1. is the object whose sibling pointers all match the
           original's (the strongest structural evidence), or else
        2. was placed by the address map through something unique,
           not by interpolation.
        """

        status, best = self.validator.select(candidates)

        if status is not ResolutionStatus.AMBIGUOUS:
            return status, best

        def having(test):
            return [
                c for c in candidates
                if any(test(m) for m in c.methods)
            ]

        for group in (
            having(lambda m: m == "address_map_object_signature"),
            having(
                lambda m: m.startswith("address_map")
                and not m.endswith("interpolated")
            ),
        ):

            if (
                len(group) == 1
                and group[0].confidence >= self.validator.min_confidence
            ):
                return ResolutionStatus.RESOLVED, group[0]

            if group:
                break

        return status, best

    def _settle_collisions(self, resolutions):
        """
        Two data patches must not end up at one location. The patch
        with the stronger claim (the object signature, then the higher
        confidence) keeps it; the other is decided again without that
        location. Equal claims leave both undecided.
        """

        def claim(resolution):
            return (
                "address_map_object_signature" in resolution.methods,
                round(resolution.confidence, 6),
            )

        changed = True

        while changed:

            changed = False

            owners = {}

            for resolution in resolutions:

                if (
                    resolution.kind == "data"
                    and resolution.status is ResolutionStatus.RESOLVED
                ):
                    owners.setdefault(
                        (resolution.section, resolution.rva), []
                    ).append(resolution)

            for (_section, rva), claimants in owners.items():

                if len(claimants) < 2:
                    continue

                claimants.sort(key=claim, reverse=True)

                tie = claim(claimants[0]) == claim(claimants[1])

                for loser in claimants if tie else claimants[1:]:

                    if tie:

                        loser.status = ResolutionStatus.AMBIGUOUS
                        loser.message = (
                            f"another patch resolves to RVA 0x{rva:x} "
                            f"with equal evidence"
                        )

                    else:

                        loser.candidates = [
                            c for c in loser.candidates if c.rva != rva
                        ]

                        status, best = self._select(loser.candidates)

                        loser.status = status

                        loser.rva = best.rva if best else None
                        loser.confidence = best.confidence if best else 0.0
                        loser.methods = best.methods if best else []

                        loser.message = (
                            ""
                            if status is ResolutionStatus.RESOLVED
                            else f"RVA 0x{rva:x} belongs to another "
                                 f"patch and no other location stands out"
                        )

                    changed = True

    def cross_check(self, resolutions):
        """
        Compare where each data patch was placed with where the
        pointer graph, which shares nothing with the rules that placed
        it, puts the same address. A disagreement rejects the patch:
        one of the two is wrong and nothing says which.
        """

        target = self.target

        for resolution in resolutions:

            if (
                resolution.status is not ResolutionStatus.RESOLVED
                or resolution.recorded_rva is None
                or resolution.rva is None
            ):
                continue

            by_graph = target.graph_location(resolution.recorded_rva)

            if by_graph is None:
                continue

            if by_graph == resolution.rva:

                if "graph_identity" not in resolution.methods:
                    resolution.methods.append("graph_identity")

                continue

            resolution.status = ResolutionStatus.AMBIGUOUS

            resolution.message = (
                f"found at 0x{resolution.rva:x}, but the pointer "
                f"graph puts it at 0x{by_graph:x}"
            )

    def refine(
        self,
        resolutions: list[Resolution],
        patches: list,
    ):
        """
        Settle patches that are ambiguous only because the same data
        occurs several times and each occurrence has its own patch.

        patches[i] is the DataPatch of resolutions[i], or None.

        1. Elimination: a location already taken by a resolved patch
           is no longer a candidate for the others.
        2. Group assignment: k patches making the identical change,
           left with the same k candidates, take one each, in address
           order. The result is the same whichever takes which.
        """

        pending = (
            ResolutionStatus.AMBIGUOUS,
            ResolutionStatus.LOW_CONFIDENCE,
        )

        self._settle_collisions(resolutions)

        def rescore(candidates, removed):

            rescored = []

            for candidate in candidates:

                items = [
                    (
                        score,
                        method,
                        max(
                            1,
                            sharing - sum(
                                1
                                for other in removed
                                if method in other.methods
                            ),
                        ),
                    )
                    for score, method, sharing in candidate.evidence
                ]

                rescored.append(
                    self._candidate(candidate.rva, items)
                )

            rescored.sort(key=lambda c: (-c.confidence, c.rva))

            return rescored

        def accept(resolution, candidate, method):

            resolution.status = ResolutionStatus.RESOLVED
            resolution.rva = candidate.rva
            resolution.confidence = candidate.confidence
            resolution.methods = candidate.methods + [method]
            resolution.message = ""

        changed = True

        while changed:

            changed = False

            claimed = {
                (r.section, r.rva)
                for r in resolutions
                if r.kind == "data"
                and r.status in (
                    ResolutionStatus.RESOLVED,
                    ResolutionStatus.ALREADY_PATCHED,
                )
            }

            for resolution in resolutions:

                if (
                    resolution.kind != "data"
                    or resolution.status not in pending
                ):
                    continue

                removed = [
                    c
                    for c in resolution.candidates
                    if (resolution.section, c.rva) in claimed
                ]

                remaining = [
                    c
                    for c in resolution.candidates
                    if (resolution.section, c.rva) not in claimed
                ]

                if not removed or not remaining:
                    continue

                resolution.candidates = rescore(remaining, removed)

                status, best = self._select(
                    resolution.candidates
                )

                if status is ResolutionStatus.RESOLVED:

                    accept(resolution, best, "elimination")

                    claimed.add((resolution.section, best.rva))

                    changed = True

        groups = {}

        for resolution, patch in zip(resolutions, patches):

            if (
                patch is None
                or resolution.status not in pending
                or not resolution.candidates
            ):
                continue

            key = (
                resolution.section,
                patch.original,
                patch.patched,
                frozenset(c.rva for c in resolution.candidates),
            )

            groups.setdefault(key, []).append(resolution)

        for (_section, _old, _new, rvas), members in groups.items():

            if len(members) != len(rvas):
                continue

            members.sort(key=lambda r: r.recorded_rva or 0)

            for resolution, rva in zip(members, sorted(rvas)):

                others = [
                    c
                    for c in resolution.candidates
                    if c.rva != rva
                ]

                chosen = rescore(
                    [
                        c
                        for c in resolution.candidates
                        if c.rva == rva
                    ],
                    others,
                )[0]

                if chosen.confidence >= self.validator.min_confidence:
                    accept(resolution, chosen, "group_assignment")

    def _decide(
        self,
        kind,
        patch_id,
        section,
        recorded_rva,
        evidence,
        already_patched=None,
    ):

        candidates = [
            self._candidate(rva, items)
            for rva, items in evidence.items()
        ]

        candidates.sort(key=lambda c: (-c.confidence, c.rva))

        status, best = self._select(candidates)

        resolution = Resolution(
            kind=kind,
            patch_id=patch_id,
            status=status,
            section=section,
            recorded_rva=recorded_rva,
            candidates=candidates,
        )

        if best is not None:
            resolution.rva = best.rva
            resolution.confidence = best.confidence
            resolution.methods = best.methods

        if status is ResolutionStatus.NOT_FOUND:

            if already_patched:

                #
                # "Already there" is a claim about a place like any
                # other: the same confidence and the same lead over
                # the next place are asked of it
                #

                patched_candidates = [
                    self._candidate(rva, items)
                    for rva, items in already_patched.items()
                ]

                patched_status, best_patched = self._select(
                    patched_candidates
                )

                resolution.rva = best_patched.rva
                resolution.confidence = best_patched.confidence
                resolution.methods = best_patched.methods

                if patched_status is ResolutionStatus.RESOLVED:

                    resolution.status = ResolutionStatus.ALREADY_PATCHED
                    resolution.message = "patched bytes already present"

                else:

                    resolution.status = patched_status
                    resolution.candidates = sorted(
                        patched_candidates,
                        key=lambda c: (-c.confidence, c.rva),
                    )
                    resolution.rva = None
                    resolution.message = (
                        f"the patched bytes are present at RVA "
                        f"0x{best_patched.rva:x}, but that place only "
                        f"reaches {best_patched.confidence:.2f}"
                        if patched_status
                        is ResolutionStatus.LOW_CONFIDENCE
                        else
                        f"the patched bytes are present at "
                        f"{len(patched_candidates)} places that "
                        f"nothing tells apart"
                    )

            else:

                resolution.message = (
                    "no location matches the original code or data"
                )

        elif status is ResolutionStatus.LOW_CONFIDENCE:

            resolution.message = (
                f"best candidate only reaches "
                f"{best.confidence:.2f}"
            )

        elif status is ResolutionStatus.AMBIGUOUS:

            resolution.message = (
                f"{len(candidates)} candidates, runner-up at "
                f"{candidates[1].confidence:.2f}"
            )

        return resolution

    #
    # Instruction blocks
    #

    def _block_positions_in(self, f, canon):
        """
        RVAs inside function f where the canonical sequence occurs.
        """

        if f["first_index"] is None:
            return []

        body = self.target.an.disassembly[f["section"]][
            f["first_index"]:f["end_index"]
        ]

        texts = [ins["canonical"] for ins in body]

        return [
            body[i]["rva"]
            for i in range(len(texts) - len(canon) + 1)
            if texts[i:i + len(canon)] == canon
        ]

    def _anchors_verified(self, name, index, instruction):
        """
        True when every recorded string / import anchor is found at
        the same distance from this candidate. None when the patch
        has no such anchors.
        """

        an = self.target.an

        instructions = an.disassembly[name]

        lo, hi = an.code.bounds(name, index)

        expected = [
            ("string", x["distance"], x["string"])
            for x in instruction.get("string_refs", [])
        ] + [
            ("import", x["distance"], (x["dll"], x["name"]))
            for x in instruction.get("import_refs", [])
        ]

        if not expected:
            return None

        for kind, distance, value in expected:

            j = index + distance

            if not lo <= j < hi:
                return False

            ref = instructions[j]["ref"]

            if ref is None:
                return False

            if kind == "import":

                if an.image.imports.get(ref) != value:
                    return False

            else:

                text = an.image.string_at(ref)

                if not text or text[1] != value:
                    return False

        return True

    def _string_order(self, block, name, index, count):
        """
        Compare where a candidate lies among the strings its function
        refers to with what patchgen recorded for the block
        (string_order). False when a string recorded only before the
        block is referred to only after the candidate, or the reverse;
        True when at least one recorded string is on its side and none
        contradicts; None when there is nothing to compare.
        """

        order = block.get("string_order")

        if not order or not (order["before"] or order["after"]):
            return None

        before = set()
        after = set()

        for j, text in self._function_strings(name, index):

            if j < index:
                before.add(text)

            elif j >= index + count:
                after.add(text)

        supported = False

        for recorded, here, there in (
            (order["before"], before, after),
            (order["after"], after, before),
        ):

            for text in recorded:

                if text in here and text in there:
                    # On both sides in this build: says nothing
                    continue

                if text in here:
                    supported = True

                elif text in there:
                    return False

        return True if supported else None

    def _function_strings(self, name, index):

        an = self.target.an

        key = (name, an.code.bounds(name, index))

        if key not in self._strings_cache:

            self._strings_cache[key] = pg.function_strings(
                an, name, index
            )

        return self._strings_cache[key]

    def _shapes(self, f):
        """
        Shape hashes of the instructions of function f.
        """

        key = (f["section"], f["first_index"], f["end_index"])

        if key not in self._shapes_cache:

            self._shapes_cache[key] = [
                pg.shape_hash(ins["canonical"])
                for ins in self.target.an.disassembly[f["section"]][
                    f["first_index"]:f["end_index"]
                ]
            ]

        return self._shapes_cache[key]

    def _alignment(self, block, f, canon):
        """
        {rva: (before, after)} for every place of function f that
        holds the block's instructions, immediates and displacements
        aside: how many of the neighbours patchgen recorded
        (alignment) agree there on each side, counted outwards until
        the first that differs. None when the patch has no such
        record.
        """

        recorded = block.get("alignment")

        if not recorded or f is None or f["first_index"] is None:
            return None

        body = self.target.an.disassembly[f["section"]][
            f["first_index"]:f["end_index"]
        ]

        shapes = self._shapes(f)

        wanted = [pg.shape_hash(text) for text in canon]

        digits = pg.SHAPE_DIGITS

        before, after = (
            [text[i:i + digits] for i in range(0, len(text), digits)]
            for text in (recorded["before"], recorded["after"])
        )

        size = len(wanted)

        extents = {}

        for i in range(len(shapes) - size + 1):

            if shapes[i:i + size] != wanted:
                continue

            k = 0

            while (
                k < len(before)
                and i - 1 - k >= 0
                and shapes[i - 1 - k] == before[k]
            ):
                k += 1

            m = 0

            while (
                m < len(after)
                and i + size + m < len(shapes)
                and shapes[i + size + m] == after[m]
            ):
                m += 1

            extents[body[i]["rva"]] = (k, m)

        return extents

    def _aligned_interval(self, block, f, canon=None):
        """
        (first, last, exact): where in function f, as indexes into
        its instructions, the block can start according to an
        alignment of its recorded neighbourhood with the function.
        canon: the instructions looked for in the block's place (the
        original ones unless given).
        exact when the block itself is part of the alignment; first
        equals last too when it lies in a replaced stretch of the same
        length. last < first when its place is gone. None when the
        patch has no such record or the function is too long.

        Unlike the count of agreeing neighbours, an alignment is not
        stopped by a changed instruction next to the block.
        """

        recorded = block.get("alignment")

        if not recorded or f is None or f["first_index"] is None:
            return None

        if canon is None:

            canon = [
                ins["canonical_original"]
                for ins in block["instructions"]
            ]

        key = (
            id(block),
            tuple(canon),
            f["section"],
            f["first_index"],
            f["end_index"],
        )

        if key in self._interval_cache:
            return self._interval_cache[key][1]

        shapes = self._shapes(f)

        digits = pg.SHAPE_DIGITS

        before, after = (
            [text[i:i + digits] for i in range(0, len(text), digits)]
            for text in (recorded["before"], recorded["after"])
        )

        wanted = [pg.shape_hash(text) for text in canon]

        size = len(wanted)

        start = len(before)

        result = None

        if len(shapes) <= ALIGNMENT_FUNCTION_LIMIT:

            sequence = before[::-1] + wanted + after

            left = None
            right = None

            for i, j, k in difflib.SequenceMatcher(
                None, sequence, shapes, autojunk=False
            ).get_matching_blocks():

                if not k:
                    continue

                if i <= start and start + size <= i + k:

                    result = (j + start - i, j + start - i, True)

                    break

                if i < start:

                    last = min(i + k, start) - 1

                    left = (last, j + last - i)

                if i + k > start + size and right is None:

                    first = max(i, start + size)

                    right = (first, j + first - i)

            if result is None:

                lo = left[1] + 1 if left else 0

                hi = (right[1] if right else len(shapes)) - size

                if (
                    left
                    and right
                    and right[0] - left[0] == right[1] - left[1]
                ):
                    lo = hi = left[1] + start - left[0]

                result = (lo, hi, False)

        # The block is kept with the result: its id must stay its own
        self._interval_cache[key] = (block, result)

        return result

    def _agreement(self, block, f, canon):
        """
        (score, rivals, pinned) for the places of function f that
        hold the instructions canon, immediates and displacements
        aside. None when the patch has no recorded neighbourhood.

        score(index) is how far the recorded neighbours are found
        again before and after that place, counted outwards from it
        (_extension: instructions added, removed or changed next to
        it cost a little and do not end the count). rivals are the
        indexes of the places most like the recorded neighbourhood.
        pinned is the index an alignment of the whole neighbourhood
        with the function gives the block, whatever stands there.
        """

        extents = self._alignment(block, f, canon)

        if extents is None:
            return None

        key = (
            id(block),
            tuple(canon),
            f["section"],
            f["first_index"],
            f["end_index"],
        )

        if key in self._agreement_cache:
            return self._agreement_cache[key][1]

        shapes = self._shapes(f)

        digits = pg.SHAPE_DIGITS

        recorded = block["alignment"]

        before, after = (
            [text[i:i + digits] for i in range(0, len(text), digits)]
            for text in (recorded["before"], recorded["after"])
        )

        size = len(canon)

        by_rva = self.target.an.code.by_rva

        places = {
            by_rva[rva][1] - f["first_index"]: extent
            for rva, extent in extents.items()
        }

        def same_offsets(i):

            return sum(
                1
                for k in range(min(len(before), i))
                if shapes[i - 1 - k] == before[k]
            ) + sum(
                1
                for k in range(
                    min(len(after), len(shapes) - i - size)
                )
                if shapes[i + size + k] == after[k]
            )

        rivals = set(
            sorted(places, key=lambda i: -same_offsets(i))
            [:ALIGNMENT_RIVALS]
        ) | set(
            sorted(places, key=lambda i: -sum(places[i]))
            [:ALIGNMENT_RIVALS]
        )

        interval = self._aligned_interval(block, f, canon)

        pinned = None

        if (
            interval is not None
            and interval[0] == interval[1]
            and 0 <= interval[0] <= len(shapes) - size
        ):

            pinned = interval[0]

            rivals.add(pinned)

        scores = {}

        def score(i):

            if i not in scores:

                scores[i] = (
                    _extension(
                        before,
                        shapes[
                            max(0, i - len(before) - ALIGNMENT_SLACK):i
                        ][::-1],
                    ),
                    _extension(
                        after,
                        shapes[
                            i + size:
                            i + size + len(after) + ALIGNMENT_SLACK
                        ],
                    ),
                )

            return scores[i]

        result = (score, rivals, pinned)

        self._agreement_cache[key] = (block, result)

        return result

    def _out_of_place(self, block, f, rva, canon):
        """
        True when rva, a place of function f holding the instructions
        canon, is not beyond doubt where the block's recorded
        neighbourhood puts it: another place has the recorded
        neighbours to the letter and this one has not, or the
        neighbourhood does not agree here clearly further than at
        every other place of the function.

        Not asked of a function whose code is identical to the
        original's: the address map places the block there.
        """

        function = block.get("function")

        if (
            function is not None
            and self.target.map is not None
            and self.target.map._is_identical(
                int(function["start_rva"], 16)
            )
        ):
            return False

        agreement = self._agreement(block, f, canon)

        location = self.target.an.code.by_rva.get(rva)

        if agreement is None or location is None:
            return False

        index = location[1] - f["first_index"]

        exact = self._exact_places(block, f, canon)

        if exact and rva not in exact:
            return True

        score, rivals, pinned = agreement

        instructions = self.target.an.disassembly[f["section"]]

        def near_rva(i):
            return instructions[f["first_index"] + i]["rva"]

        def text_at(i):
            return [
                ins["canonical"]
                for ins in instructions[
                    f["first_index"] + i:
                    f["first_index"] + i + len(canon)
                ]
            ]

        here = score(index)

        for other in rivals:

            if other == index:
                continue

            there = score(other)

            #
            # On a side where nothing next to this place agrees,
            # another place agrees: at best a doubt, however far this
            # one agrees on its other side
            #

            if any(
                mine < ALIGNMENT_NEAREST
                and theirs - mine >= ALIGNMENT_LEAD
                for mine, theirs in zip(here, there)
            ):
                return True

            lead = sum(here) - sum(there)

            if lead >= ALIGNMENT_LEAD:
                continue

            #
            # A place next to this one is the same neighbourhood seen
            # shifted (a run of like instructions): the alignment of
            # the whole neighbourhood tells them apart
            #

            if (
                abs(other - index) < ALIGNMENT_NEAR
                and lead > -ALIGNMENT_LEAD
                and (
                    index == pinned
                    # Or the neighbours recorded to the letter, which
                    # are here and not there (a run of like
                    # instructions with different constants)
                    or (
                        rva in exact
                        and near_rva(other) not in exact
                    )
                    # Or, the neighbourhoods being as good as equal,
                    # the block's own instructions to the letter,
                    # which are here and not there (a statement
                    # between the two was added or removed)
                    or (
                        abs(lead) < ALIGNMENT_LEAD
                        and text_at(index) == list(canon)
                        and text_at(other) != list(canon)
                    )
                )
            ):
                continue

            return True

        return False

    def _exact_places(self, block, f, canon):
        """
        RVAs of function f where the instructions canon stand between
        exactly the neighbours recorded for the block's first
        instruction (at least four on each side).
        """

        first = block["instructions"][0]

        before = first.get("instruction_context_before", [])
        after = first.get("instruction_context_after", [])

        if (
            len(before) < ALIGNMENT_NEAREST
            or len(after) < ALIGNMENT_NEAREST
        ):
            return set()

        texts = [
            ins["canonical"]
            for ins in self.target.an.disassembly[f["section"]][
                f["first_index"]:f["end_index"]
            ]
        ]

        body = self.target.an.disassembly[f["section"]]

        return {
            body[f["first_index"] + i]["rva"]
            for i in range(len(before), len(texts) - len(after))
            if texts[i] == canon[0]
            and texts[i - len(before):i] == before
            and texts[i + 1:i + 1 + len(after)] == after
        }

    def _aligned_place(self, block, f, canon):
        """
        The RVA the alignment of the whole recorded neighbourhood
        gives the block in function f, when the block itself is part
        of that alignment and no other place of the function comes
        near it. None otherwise.
        """

        interval = self._aligned_interval(block, f, canon)

        if interval is None or not interval[2]:
            return None

        body = self.target.an.disassembly[f["section"]][
            f["first_index"]:f["end_index"]
        ]

        rva = body[interval[0]]["rva"]

        if self._out_of_place(block, f, rva, canon):
            return None

        return rva

    def _orphan_places(self, block, canon):
        """
        For a block whose function has no counterpart the address map
        knows of: [(score, rva, function)] of every place of this
        build that holds the block's instructions (immediates and
        displacements aside) in a function that is not the
        counterpart of another one, best first. The score is how far
        the block's recorded neighbourhood is found again around the
        place (see _agreement).
        """

        if not block.get("alignment") or self.target.map is None:
            return []

        an = self.target.an

        if self._shape_index is None:

            self._shape_index = {}

            for name, instructions in an.disassembly.items():

                for i, ins in enumerate(instructions):

                    self._shape_index.setdefault(
                        pg.shape_hash(ins["canonical"]), []
                    ).append((name, i))

        if self._paired_targets is None:

            self._paired_targets = {
                pair[0] for pair in self.target.map.functions.values()
            }

        wanted = [pg.shape_hash(text) for text in canon]

        places = []

        for name, i in self._shape_index.get(wanted[0], []):

            instructions = an.disassembly[name]

            if [
                pg.shape_hash(ins["canonical"])
                for ins in instructions[i:i + len(wanted)]
            ] != wanted:
                continue

            rva = instructions[i]["rva"]

            f = an.function_at(rva)

            if (
                f is None
                or f["first_index"] is None
                or f["section"] != name
                or f["start"] in self._paired_targets
                or not f["first_index"] <= i < f["end_index"]
            ):
                continue

            agreement = self._agreement(block, f, canon)

            if agreement is None:
                continue

            places.append(
                (sum(agreement[0](i - f["first_index"])), rva, f)
            )

        places.sort(key=lambda x: (-x[0], x[1]))

        return places

    def _orphan_function(self, block, canon):
        """
        The function of this build that a block belongs to when the
        address map has no counterpart for the block's function: the
        one in which the block's recorded neighbourhood is found
        again (a third of it, ORPHAN_MINIMUM instructions at least),
        when no place in any other function comes within ORPHAN_LEAD
        of that. None otherwise; several functions with the same code
        are not told apart by this.

        Where in that function the block is, is left to the rules
        for a function that changed.
        """

        key = (id(block), tuple(canon))

        if key in self._orphan_cache:
            return self._orphan_cache[key][1]

        places = self._orphan_places(block, canon)

        found = None

        if places:

            recorded = block["alignment"]

            whole = (
                len(recorded["before"]) + len(recorded["after"])
            ) // pg.SHAPE_DIGITS

            best = places[0]

            elsewhere = max(
                (
                    score
                    for score, _rva, f in places
                    if f["start"] != best[2]["start"]
                ),
                default=None,
            )

            if best[0] >= max(ORPHAN_MINIMUM, whole // 3) and (
                elsewhere is None
                or best[0] - elsewhere >= ORPHAN_LEAD
            ):
                found = best[2]

        self._orphan_cache[key] = (block, found)

        return found

    def field_displacement(self, block, block_rva, index, field):
        """
        The offset, in this build, of the structure field that the
        patched instruction number index of a block reaches (see
        patchgen.describe_fields). block_rva is where the block was
        found.

        Returns (displacement, votes): votes is {displacement: number
        of instructions of this build that say so}. One displacement
        with all the votes is the answer, or the recorded one when no
        other got more; (None, votes) when the instructions disagree
        otherwise, and (None, {}) when none of them could be found
        again.
        """

        pg_access = pg.field_access

        size = field["size"]

        votes = {}

        def vote(rva):

            ins = self.target.instruction_at(rva)

            if ins is None:
                return

            access = pg_access(ins["bytes"])

            if access is not None and access[0] == size:
                votes[access[1]] = votes.get(access[1], 0) + 1

        #
        # The instruction it replaces, or another one of the block,
        # reaches the same field: what this build has there
        #

        if field.get("same_as_original"):
            vote(block_rva + 4 * index)

        for j in field.get("in_block", []):
            vote(block_rva + 4 * j)

        #
        # Other instructions of the original that reach it, found
        # again by the address map or by their own neighbourhood
        #

        for witness in field.get("witnesses", []):

            o_rva = int(witness["rva"], 16)

            mapped = self.target.translate(o_rva, interpolate=False)

            if mapped is not None:

                vote(mapped[0])

                continue

            if self.target.map is None:
                continue

            pair = self.target.map.function(
                int(witness["function_start_rva"], 16)
            )

            f = self.target.an.function_at(pair[0]) if pair else None

            if f is None or f["first_index"] is None:
                continue

            stand_in = {
                "start_rva": witness["rva"],
                "function": {"start_rva": witness["function_start_rva"]},
                "instructions": [
                    {"canonical_original": witness["canonical"]}
                ],
                "alignment": witness["alignment"],
            }

            # Kept: the caches are keyed by the object
            self._field_stand_ins.append(stand_in)

            place = self._aligned_place(
                stand_in, f, [witness["canonical"]]
            )

            if place is not None:
                vote(place)

        #
        # Where the patch only moves an access to another field of
        # the same structure (the same instruction, another offset),
        # the field it replaces says how far that structure moved in
        # this build. The instructions asked above may reach other
        # structures at the same offset, so this is the better
        # witness: its answer is taken when nothing was asked or one
        # of those asked gives it too, and nothing is taken when all
        # of them say otherwise.
        #

        replaced = field.get("replaces_displacement")

        here = self.target.instruction_at(block_rva + 4 * index)

        access = pg_access(here["bytes"]) if here else None

        if (
            replaced is not None
            and access is not None
            and access[0] == size
        ):

            expected = (
                int(field["displacement"], 16)
                + access[1]
                - int(replaced, 16)
            )

            if not votes or expected in votes:
                return expected, votes or {expected: 1}

            return None, votes

        if len(votes) == 1:
            return next(iter(votes)), votes

        #
        # Several answers: some of the instructions asked reach other
        # structures that have a field at the same offset. The
        # recorded offset stands when no other answer was given more
        # often; anything else is no answer.
        #

        recorded = int(field["displacement"], 16)

        if votes and votes.get(recorded, 0) >= max(votes.values()):
            return recorded, votes

        return None, votes

    def _block_owner(self, block, canon, canon_patched):
        """
        (function of this build, score) the block belongs to: the
        counterpart of its function by the address map, by its calls,
        or the function in which the block's recorded neighbourhood is
        found again, around the original instructions or around the
        patched ones. (None, None) when nothing says.
        """

        target = self.target

        function = block.get("function")

        if target.map is None or function is None:
            return (None, None)

        start = int(function["start_rva"], 16)

        pair = target.map.function(start)

        if pair is not None:
            return (target.an.function_at(pair[0]), MATCHED_FUNCTION_SCORE)

        found = target.map.function_by_calls(start)

        if found is not None:
            return (target.an.function_at(found), CALL_SIGNATURE_SCORE)

        matched = self._orphan_function(block, canon)

        if matched is None and canon_patched != canon:
            matched = self._orphan_function(block, canon_patched)

        return (matched, CALL_SIGNATURE_SCORE if matched else None)

    def _block_already_patched(self, block, canon_patched, first):
        """
        {rva: evidence} when the function the block belongs to holds,
        at exactly one place, the patched instructions between the
        block's recorded neighbours: this build already is what the
        patch makes of the original.

        Every place of the function that holds the original or the
        patched instructions (whatever their immediates) between those
        neighbours is a candidate, and so is the place an alignment of
        the whole recorded neighbourhood gives the block. There has to
        be one, it has to hold the patched instructions, and each of
        them has to be the recorded patched instruction: the same
        bytes (or the same with this build's registers, where the
        code around shows the renaming), a branch that goes where the
        patch sends it in this build, an instruction of the block the
        patch moved. Not for a patch that refers to added code.
        """

        target = self.target

        an = target.an

        instructions = block["instructions"]

        canon = [ins["canonical_original"] for ins in instructions]

        if canon_patched == canon or "DATA" in canon + canon_patched:
            return {}

        for ins in instructions:

            reference = ins.get("patched_reference")

            if ins.get("moved_from") is not None:
                continue

            if reference is None:

                if ins.get("patch_target_rva") is not None:
                    return {}

                continue

            if (
                reference.get("kind") != "branch"
                or reference["target"].get("internal")
            ):
                return {}

        matched, score = self._block_owner(block, canon, canon_patched)

        if matched is None or matched["first_index"] is None:
            return {}

        body = an.disassembly[matched["section"]][
            matched["first_index"]:matched["end_index"]
        ]

        def like(text):
            return _IMMEDIATE_RE.sub("#I", loosen(text))

        texts = [ins["canonical"] for ins in body]

        likes = [like(text) for text in texts]

        forms = (
            [like(text) for text in canon],
            [like(text) for text in canon_patched],
        )

        size = len(canon_patched)

        before = first.get("instruction_context_before", [])

        after = instructions[-1].get("instruction_context_after", [])

        hits = [
            body[i]["rva"]
            for i in range(len(body) - size + 1)
            if likes[i:i + size] in forms
            and self._loose_context_around(
                matched, body[i]["rva"], size, before, after
            )
        ]

        aligned = self._aligned_place(block, matched, canon_patched)

        if aligned is not None and aligned not in hits:
            hits.append(aligned)

        hits = [
            rva
            for rva in hits
            if self._string_order(
                block, matched["section"], an.code.by_rva[rva][1], size
            ) is not False
            and not self._out_of_place(block, matched, rva, canon_patched)
        ]

        if len(hits) != 1:
            return {}

        at = an.code.by_rva[hits[0]][1] - matched["first_index"]

        if texts[at:at + size] != canon_patched:
            return {}

        for position, ins in enumerate(instructions):

            found = body[at + position]

            moved = ins.get("moved_from")

            if moved is not None:

                # This build's own copy of an instruction of the block
                if (
                    not 0 <= moved < size
                    or found["masked"]
                    != instructions[moved].get("original_masked_bytes")
                    or arm64.is_pc_relative(
                        arm64.word(bytes.fromhex(found["bytes"]))
                    )
                ):
                    return {}

                continue

            patched = ins.get("patched_bytes")

            reference = ins.get("patched_reference")

            if reference is None:

                if found["bytes"] == patched:

                    #
                    # The patch's own bytes, so the registers of the
                    # patch's base: not where the code around says
                    # that this build keeps another value in them
                    # (the same word on another variable)
                    #

                    if registers.identity_contradiction(
                        target, ins, found["rva"]
                    ) is not None:
                        return {}

                    continue

                if ins.get("field") or not registers.same_but_registers(
                    target, ins, found["rva"], patched, found["bytes"]
                ):
                    return {}

                continue

            #
            # A branch into code the base has: the same branch, going
            # where the patch sends it in this build
            #

            w = arm64.word(bytes.fromhex(found["bytes"]))

            p = arm64.word(bytes.fromhex(patched))

            if not any(
                is_branch(w) and is_branch(p) and w & ~bits == p & ~bits
                for is_branch, bits in (
                    (arm64.is_branch26, 0x03FFFFFF),
                    (arm64.is_branch19, 0x00FFFFE0),
                    (arm64.is_branch14, 0x0007FFE0),
                )
            ):
                return {}

            wanted = target.resolve_address(
                reference["target"], equivalent=True
            )

            if (
                wanted is None
                or arm64.branch_target(w, found["rva"]) != wanted[0]
            ):
                return {}

        return {hits[0]: [(score, "patched_code_present", 1)]}

    def _loose_block_match(self, block, canon, first):
        """
        Last resort for a block whose function was matched to a
        changed function of the target: the same instructions except
        for memory displacements, with at least four such neighbours
        on each side, at exactly one place in that function.
        """

        target = self.target

        function = block.get("function")

        if target.map is None or function is None:
            return {}

        pair = target.map.function(int(function["start_rva"], 16))

        matched = (
            target.an.function_at(pair[0])
            if pair is not None
            else None
        )

        if pair is None and target.map.function_by_calls(
            int(function["start_rva"], 16)
        ) is None:

            # No counterpart the map knows of: the function in which
            # the block's recorded neighbourhood is found again
            matched = self._orphan_function(block, canon)

        if matched is None or matched["first_index"] is None:
            return {}

        body = target.an.disassembly[matched["section"]][
            matched["first_index"]:matched["end_index"]
        ]

        texts = [loosen(ins["canonical"]) for ins in body]

        wanted = [loosen(text) for text in canon]

        radius = 4

        before = [
            loosen(t)
            for t in first.get("instruction_context_before", [])
        ][-radius:]

        after = [
            loosen(t)
            for t in first.get("instruction_context_after", [])
        ][:radius]

        if len(before) < radius or len(after) < radius:
            return {}

        hits = [
            body[i]["rva"]
            for i in range(radius, len(texts) - radius)
            if texts[i:i + len(wanted)] == wanted
            and texts[i - radius:i] == before
            and texts[i + 1:i + 1 + radius] == after
        ]

        if len(hits) != 1:

            #
            # Or where an alignment of the block's whole recorded
            # neighbourhood puts it, when an instruction next to it
            # was added or removed as well
            #

            aligned = self._aligned_place(block, matched, canon)

            if aligned is None:
                return {}

            i = target.an.code.by_rva[aligned][1] - matched["first_index"]

            if texts[i:i + len(wanted)] != wanted:
                return {}

            hits = [aligned]

        name, index = target.an.code.by_rva[hits[0]]

        if self._string_order(block, name, index, len(canon)) is False:
            return {}

        if self._out_of_place(block, matched, hits[0], canon):
            return {}

        return {
            hits[0]: [(MATCHED_FUNCTION_SCORE, "loose_match", 1)]
        }

    def _loose_positions(self, f, canon, first, radius=4):
        """
        RVAs inside function f where the block and its recorded
        neighbours occur, memory displacements aside.
        """

        body = self.target.an.disassembly[f["section"]][
            f["first_index"]:f["end_index"]
        ]

        texts = [loosen(ins["canonical"]) for ins in body]

        wanted = [loosen(text) for text in canon]

        return [
            body[i]["rva"]
            for i in range(len(texts) - len(wanted) + 1)
            if texts[i:i + len(wanted)] == wanted
            and self._loose_context_at(f, body[i]["rva"], first, radius)
        ]

    def _loose_context_at(self, f, rva, first, radius=4):
        """
        True when the instruction at rva, inside function f, has the
        recorded neighbours of the block's first instruction: the same
        instructions except for memory displacements, radius of them
        on each side. Fewer are accepted on a side only where the
        recorded context stops at the start or end of the function and
        the candidate is at the same distance from it.
        """

        return self._loose_context_around(
            f,
            rva,
            1,
            first.get("instruction_context_before", []),
            first.get("instruction_context_after", []),
            radius,
        )

    def _loose_context_around(self, f, rva, size, before, after, radius=4):
        """
        _loose_context_at for size instructions at rva and the
        neighbours recorded before the first and after the last of
        them.
        """

        location = self.target.an.code.by_rva.get(rva)

        if location is None or f["first_index"] is None:
            return False

        name, index = location

        if name != f["section"]:
            return False

        before = [loosen(t) for t in before][-radius:]

        after = [loosen(t) for t in after][:radius]

        lo = index - len(before)
        hi = index + size + len(after)

        if (
            not before and not after
            or lo < f["first_index"]
            or hi > f["end_index"]
            or (len(before) < radius and lo != f["first_index"])
            or (len(after) < radius and hi != f["end_index"])
        ):
            return False

        texts = [
            loosen(ins["canonical"])
            for ins in self.target.an.disassembly[name][lo:hi]
        ]

        return (
            texts[:len(before)] == before
            and texts[len(before) + size:] == after
        )

    def resolve_block(
        self,
        block: dict,
    ) -> Resolution:

        target = self.target

        an = target.an

        code = an.code

        instructions = block["instructions"]

        first = instructions[0]

        canon = [
            ins["canonical_original"]
            for ins in instructions
        ]

        canon_patched = [
            ins["canonical_patched"]
            for ins in instructions
        ]

        recorded = int(block["start_rva"], 16)

        evidence = {}

        def add(rva, score, method, sharing=1):
            evidence.setdefault(rva, []).append(
                (score, method, sharing)
            )

        #
        # PA-05: the enclosing function, found by fingerprint
        #

        function = block.get("function")

        if function is not None and first.get("function"):

            offset = int(first["function"]["offset"], 16)

            matches = target.by_semantic.get(
                function["semantic_fingerprint"],
                [],
            )

            for f in matches:
                add(
                    f["start"] + offset,
                    FUNCTION_FINGERPRINT_SCORE,
                    "function_fingerprint",
                    len(matches),
                )

            if not matches and function.get("call_graph_hash"):

                #
                # The function body changed, but it still calls the
                # same functions in the same order.
                #

                matches = target.by_call_graph.get(
                    function["call_graph_hash"],
                    [],
                )

                positions = [
                    rva
                    for f in matches
                    for rva in self._block_positions_in(f, canon)
                ]

                for rva in positions:
                    add(
                        rva,
                        CALL_GRAPH_SCORE,
                        "call_graph",
                        len(positions),
                    )

        #
        # The address map: the same offset in a function with
        # identical code, or the same occurrence of the instructions
        # in a function that was matched although it changed.
        #

        mapped = target.translate(recorded, interpolate=False)

        # The function of the target the block's function was paired
        # with, when its code is not identical
        owner = None

        # The block's function has no counterpart the map knows of
        orphan = False

        if target.map is not None and function is not None:

            pair = target.map.function(int(function["start_rva"], 16))

            if pair is not None:
                owner = an.function_at(pair[0])

            else:
                orphan = True

        if mapped is not None:

            add(mapped[0], mapped[2], "address_map")

        elif target.map is not None and function is not None:

            start = int(function["start_rva"], 16)

            pair = target.map.function(start)

            by_calls = False

            if pair is None:

                #
                # No rule matched the function (another version of
                # it): the one unmatched function of the target with
                # the same matched callers and callees.
                #

                found = target.map.function_by_calls(start)

                if found is not None:

                    pair = (found, "call_signature")

                    by_calls = True

            matched = (
                an.function_at(pair[0])
                if pair is not None
                else None
            )

            by_neighbourhood = False

            if pair is None:

                #
                # Nor that: the function in which the block's
                # recorded neighbourhood is found again, when no
                # other function comes near
                #

                matched = self._orphan_function(block, canon)

                if matched is None and canon_patched != canon:

                    #
                    # Or around the patched instructions: a build
                    # that already has the patch at this place has
                    # the block's function all the same, and a place
                    # in another function is not the block's
                    #

                    matched = self._orphan_function(block, canon_patched)

                by_neighbourhood = matched is not None

            if matched is not None:

                owner = matched

                orphan = False

                holding = self._block_positions_in(matched, canon)

                positions = holding

                occurrence = block.get("function_occurrence")

                if (
                    occurrence
                    and occurrence["count"] == len(positions)
                ):
                    positions = [positions[occurrence["index"]]]

                if not by_calls:

                    #
                    # The function changed: the text of the block and
                    # its rank among equal ones do not say enough (a
                    # moved stack slot gives another instruction the
                    # same text). Its neighbours have to be there.
                    #

                    positions = [
                        rva
                        for rva in positions
                        if self._loose_context_at(matched, rva, first)
                    ]

                    #
                    # Or, where a neighbour's immediate changed, the
                    # place an alignment of the block's recorded
                    # neighbourhood with the function gives it
                    #

                    aligned = self._aligned_place(block, matched, canon)

                    if aligned in holding and aligned not in positions:
                        positions.append(aligned)

                    positions = [
                        rva
                        for rva in positions
                        if not self._out_of_place(
                            block, matched, rva, canon
                        )
                    ]

                if by_calls:

                    #
                    # The function's code was not compared: the
                    # block's own neighbours have to be there, or the
                    # place has to be the one an alignment of the
                    # block's recorded neighbourhood with the
                    # function gives it.
                    #

                    aligned = self._aligned_place(block, matched, canon)

                    positions = [
                        rva
                        for rva in positions
                        if self._loose_context_at(matched, rva, first)
                    ]

                    if aligned in holding and aligned not in positions:
                        positions.append(aligned)

                    positions = [
                        rva
                        for rva in positions
                        if not self._out_of_place(
                            block, matched, rva, canon
                        )
                    ]

                    #
                    # And nowhere else in the function, whatever the
                    # displacements of the block itself: a moved
                    # stack slot or field must not pick the place.
                    #

                    if len(positions) != 1 or (
                        positions[0] != aligned
                        and len(
                            self._loose_positions(matched, canon, first)
                        ) != 1
                    ):
                        positions = []

                for rva in positions:
                    add(
                        rva,
                        CALL_SIGNATURE_SCORE
                        if by_calls or by_neighbourhood
                        else MATCHED_FUNCTION_SCORE,
                        "call_signature"
                        if by_calls
                        else "neighbourhood"
                        if by_neighbourhood
                        else "matched_function",
                        len(positions),
                    )

        #
        # A data word among the code: the word that the counterpart
        # of each function that loaded it loads, when it has the
        # recorded value and there is one such word
        #

        if canon[0] == "DATA" and target.map is not None:

            loaded = set()

            for referrer in first.get("loaded_by", []):

                pair = target.map.function(
                    int(referrer["function_start_rva"], 16)
                )

                f = an.function_at(pair[0]) if pair else None

                if f is None or f["first_index"] is None:
                    continue

                for ins in an.disassembly[f["section"]][
                    f["first_index"]:f["end_index"]
                ]:

                    word = (
                        target.instruction_at(ins["ref"])
                        if ins["ref"] is not None
                        else None
                    )

                    if (
                        word is not None
                        and word["canonical"] == "DATA"
                        and word["bytes"] == first.get("original_bytes")
                    ):
                        loaded.add(ins["ref"])

            if len(loaded) == 1:
                add(loaded.pop(), MATCHED_FUNCTION_SCORE, "literal_load")

        #
        # PA-04: the surrounding instructions
        #

        before = first.get("instruction_context_before", [])
        after = first.get("instruction_context_after", [])

        radii = sorted(CONTEXT_SCORES, reverse=True)

        widest = radii[0]

        full = {}       # radius -> [rva]
        one_sided = {}  # radius -> [rva]

        for name, index in code.by_key["canonical"].get(canon[0], []):

            candidates = an.disassembly[name]

            may_before = bool(before) and (
                index > 0
                and candidates[index - 1]["canonical"] == before[-1]
            )

            may_after = bool(after) and (
                index + 1 < len(candidates)
                and candidates[index + 1]["canonical"] == after[0]
            )

            if not may_before and not may_after:
                continue

            cbefore, cafter = code.window(
                name, index, widest, "canonical"
            )

            rva = candidates[index]["rva"]

            best_full = None
            best_side = None

            for radius in radii:

                same_before = cbefore[-radius:] == before[-radius:]
                same_after = cafter[:radius] == after[:radius]

                if same_before and same_after:

                    best_full = radius
                    break

                if best_side is None and (
                    (same_before and before)
                    or (same_after and after)
                ):
                    best_side = radius

            if best_full is not None:
                full.setdefault(best_full, []).append(rva)

            elif best_side is not None:
                one_sided.setdefault(best_side, []).append(rva)

        for table, factor, method in (
            (full, 1.0, "context"),
            (one_sided, ONE_SIDED_CONTEXT_FACTOR, "context_one_side"),
        ):

            for radius, rvas in table.items():

                #
                # A window of this size is shared by every candidate
                # that matched at this radius or a larger one.
                #

                sharing = sum(
                    len(others)
                    for other_radius, others in table.items()
                    if other_radius >= radius
                )

                for rva in rvas:
                    add(
                        rva,
                        CONTEXT_SCORES[radius] * factor,
                        f"{method}_{radius}",
                        sharing,
                    )

        #
        # Hard requirement: the code to be replaced is really there.
        #

        verified = {}

        misplaced = 0
        elsewhere = 0
        misaligned = 0

        if orphan and self._paired_targets is None:

            self._paired_targets = {
                pair[0] for pair in target.map.functions.values()
            }

        for rva, items in evidence.items():

            location = code.by_rva.get(rva)

            if location is None:
                continue

            name, index = location

            candidates = an.disassembly[name]

            if [
                ins["canonical"]
                for ins in candidates[index:index + len(canon)]
            ] != canon:
                continue

            #
            # A data word among the code (a constant between two
            # functions) has no text to compare: its value
            #

            if any(
                recorded["canonical_original"] == "DATA"
                and recorded.get("original_bytes") != found["bytes"]
                for recorded, found in zip(
                    instructions, candidates[index:index + len(canon)]
                )
            ):
                continue

            #
            # The block's function is known in this build: not in
            # another one
            #

            if owner is not None and not (
                name == owner["section"]
                and owner["first_index"] is not None
                and owner["first_index"] <= index < owner["end_index"]
            ):

                elsewhere += 1

                continue

            #
            # The block's function has no known counterpart: not in
            # a function that is the counterpart of another one
            #

            if orphan:

                inside = an.function_at(rva)

                if (
                    inside is not None
                    and inside["start"] in self._paired_targets
                ):

                    elsewhere += 1

                    continue

            #
            # Not where another place of the function agrees with the
            # block's neighbourhood clearly further (a repeated stanza)
            #

            if owner is not None and self._out_of_place(
                block, owner, rva, canon
            ):

                misaligned += 1

                continue

            #
            # Not at a place that lies elsewhere among the strings
            # the function refers to (a repeated stanza)
            #

            if self._string_order(block, name, index, len(canon)) is False:

                misplaced += 1

                continue

            #
            # PA-02 support: strings and imports near the block
            #

            anchors = self._anchors_verified(name, index, first)

            if anchors:
                items = items + [(ANCHOR_SCORE, "anchors", 1)]

            verified[rva] = items

        if not verified:
            verified = self._loose_block_match(block, canon, first)

        already_patched = None

        if not verified:

            already_patched = self._block_already_patched(
                block,
                canon_patched,
                first,
            )

        resolution = self._decide(
            "instruction_block",
            block.get("semantic_patch_id", block["start_rva"]),
            block["section"],
            recorded,
            verified,
            already_patched,
        )

        if (
            resolution.status is ResolutionStatus.NOT_FOUND
            and owner is not None
        ):

            #
            # The function is known and an alignment of the block's
            # neighbourhood with it leaves the block no room, or
            # room that holds other instructions: this build has the
            # code around the patch, not what the patch replaces.
            #

            interval = self._aligned_interval(block, owner)

            if interval is not None and not interval[2]:

                first_place, last_place, _exact = interval

                shapes = self._shapes(owner)

                wanted = [pg.shape_hash(text) for text in canon]

                #
                # Data among the code next to the block (a jump table,
                # constants behind a function): the block may be data
                # that happens to decode. Data is not found by its
                # text, and not finding it says nothing about whether
                # the build has it.
                #

                among_data = "DATA" in canon or any(
                    "DATA" in ins.get(key, ())
                    for ins in instructions
                    for key in (
                        "instruction_context_before",
                        "instruction_context_after",
                    )
                )

                # And the instructions are nowhere else in the
                # function either: a place the alignment missed is
                # not an absent one
                resolution.absent = not among_data and not self._block_positions_in(
                    owner, canon
                ) and (
                    last_place < first_place
                    or (
                        first_place == last_place
                        and shapes[
                            first_place:first_place + len(wanted)
                        ] != wanted
                    )
                )

                #
                # The place holds the instructions the patch writes,
                # with another destination or constant (they are not
                # what _block_already_patched accepts, or this would
                # not be reached): that is another patch or a part of
                # this one, not code the build lacks, and it is not
                # for --skip-absent to pass over.
                #

                written = [pg.shape_hash(text) for text in canon_patched]

                if (
                    resolution.absent
                    and canon_patched != canon
                    and first_place == last_place
                    and shapes[
                        first_place:first_place + len(written)
                    ] == written
                ):

                    resolution.absent = False

                    place = self.target.an.disassembly[owner["section"]][
                        owner["first_index"] + first_place
                    ]

                    resolution.message = (
                        f"the patch's place in this build (RVA "
                        f"0x{place['rva']:x}) holds neither the "
                        f"original instructions nor exactly what the "
                        f"patch writes, but the same kind of "
                        f"instruction as the patch writes with "
                        f"another destination or constant "
                        f"('{place['mnemonic']} {place['op_str']}'"
                        f"{', ...' if len(written) > 1 else ''}): "
                        f"another patch, or a part of this one, was "
                        f"applied there; --skip-absent does not "
                        f"leave it out"
                    )

                    resolution.variant = True

                    return resolution

            if resolution.absent:

                resolution.message = (
                    "this build has the code around the patch, but "
                    "not the instructions the patch replaces"
                )

                return resolution

        if (
            resolution.status is ResolutionStatus.NOT_FOUND
            and evidence
        ):
            resolution.message = (
                "the only places holding the original instructions "
                "lie elsewhere among the strings of the function"
                if misplaced
                else
                "the only places holding the original instructions "
                "are not where the rest of the function puts the patch"
                if misaligned
                else
                "the only places holding the original instructions "
                "are outside the function the patch belongs to"
                if elsewhere
                else
                "candidate locations do not contain the "
                "original instructions"
            )

        return resolution

    #
    # Jump tables of switch statements
    #

    def resolve_jump_table(
        self,
        patch: dict,
    ) -> Resolution:
        """
        A patch of entries of a jump table (patchgen: jumptable.py).

        The values of the entries are distances to the code of the
        cases and differ in every build, so the entries are not looked
        for by value. The switch is found by its dispatch code, like
        an instruction block. It has to be the same switch: entries of
        the same size, as many of them, counted from the same case, and
        leading to the same code in the same groups as in the patch's
        base. A changed entry then gets the value of the entry that
        the patch's base says leads where it leads now (or the value
        that leads where the default does). Nothing else is written.
        """

        jt = pg.jumptable

        recorded = int(patch["rva"], 16)

        anchor = self.resolve_block(patch["dispatch"])

        resolution = Resolution(
            kind="jump_table",
            patch_id=patch.get("semantic_patch_id", patch["rva"]),
            status=anchor.status,
            section=patch["section"],
            recorded_rva=recorded,
            confidence=anchor.confidence,
            methods=list(anchor.methods),
            candidates=anchor.candidates,
        )

        def refuse(message, status=ResolutionStatus.NOT_FOUND):

            resolution.status = status

            resolution.message = message

            return resolution

        if anchor.status is not ResolutionStatus.RESOLVED:

            return refuse(
                "the switch statement whose jump table the patch "
                "changes was not found by its dispatch code "
                f"(recorded at {patch['dispatch']['start_rva']}): "
                + (anchor.message or anchor.status.value),
                ResolutionStatus.NOT_FOUND
                if anchor.status is ResolutionStatus.ALREADY_PATCHED
                else anchor.status,
            )

        resolution.details = {"dispatch_rva": hex(anchor.rva)}

        table = jt.dispatch_at(self.target.an, anchor.rva)

        if table is None:

            return refuse(
                f"the code found for the switch statement, at RVA "
                f"0x{anchor.rva:x}, is not a jump table dispatch of the "
                f"known form in this build"
            )

        for key, what in (
            ("entry_size", "entries of another size"),
            ("signed", "entries of another signedness"),
            ("count", "another number of entries"),
            ("bias", "another lowest case"),
        ):

            if table[key] != patch[key]:

                return refuse(
                    f"the switch statement at RVA 0x{anchor.rva:x} has "
                    f"{what} in this build ({table[key]}, the patch's "
                    f"base {patch[key]})"
                )

        classes, to_default = jt.partition(
            table["targets"], table["default_rva"]
        )

        grouping = (
            classes,
            [i for i, flag in enumerate(to_default) if flag],
        )

        resolution.rva = table["table_rva"]

        before = (patch["partition"], patch["default_entries"])

        after = (
            patch["patched_partition"],
            patch["patched_default_entries"],
        )

        if grouping not in (before, after):

            resolution.rva = None

            return refuse(
                f"the switch statement at RVA 0x{anchor.rva:x} sends "
                f"its cases to other places in this build than in the "
                f"patch's base (which cases share their code differs), "
                f"so the patch's change has no certain meaning here"
            )

        #
        # Which cases share their code says where a changed case
        # leads only through a case the patch leaves alone (or the
        # default) that it shares its code with after the patch. A
        # case that joins nothing but other changed cases (two groups
        # of cases exchanging their code) looks the same before and
        # after: there, the address map has to say whether the entry
        # leads where the base's did or where the patch sends it.
        #

        changed = {entry["index"] for entry in patch["entries"]}

        count = table["count"]

        states = set()

        for entry in patch["entries"]:

            if any(
                not isinstance(j, int)
                or isinstance(j, bool)
                or not 0 <= j < count
                for j in [entry["index"]] + list(entry["same_as"])
            ):

                resolution.rva = None

                return refuse(
                    "the patch names an entry the jump table does not "
                    "have"
                )

            if not entry["same_as"] and not entry.get("to_default"):

                resolution.rva = None

                return refuse(
                    f"the patch sends "
                    + (
                        f"case {entry['case']}"
                        if entry.get("case") is not None
                        else f"entry {entry['index']}"
                    )
                    + " of the switch to code that no other case and "
                    "not the default leads to; where that is in this "
                    "build is not known"
                )

            if entry.get("to_default") or any(
                j not in changed for j in entry["same_as"]
            ):

                states.add(
                    "patched"
                    if grouping == after and after != before
                    else "original"
                )

                continue

            current = table["targets"][entry["index"]]

            places = [
                self.target.translate(
                    int(entry[key], 16), interpolate=False
                )
                if entry.get(key) is not None
                else None
                for key in ("original_target", "patched_target")
            ]

            leads = [
                place is not None and place[0] == current
                for place in places
            ]

            states.add(
                "original" if leads == [True, False]
                else "patched" if leads == [False, True]
                else "unknown"
            )

        if states == {"patched"}:

            resolution.status = ResolutionStatus.ALREADY_PATCHED

            resolution.message = (
                "the cases already lead where the patch sends them"
            )

            return resolution

        if states != {"original"}:

            resolution.rva = None

            return refuse(
                f"the patch sends cases of the switch statement at RVA "
                f"0x{anchor.rva:x} to the code of other cases that it "
                f"changes as well; a table that has the change looks "
                f"like one that has not, and nothing in this build "
                f"shows which of the two this one is"
                if "unknown" in states
                else
                f"the jump table of the switch statement at RVA "
                f"0x{anchor.rva:x} has a part of the patch's change "
                f"already and not the rest"
            )

        size = table["entry_size"]

        written = []

        for entry in patch["entries"]:

            index = entry["index"]

            case = (
                f"case {entry['case']}"
                if entry.get("case") is not None
                else f"entry {index}"
            )

            donors = {table["targets"][j] for j in entry["same_as"]}

            if entry.get("to_default"):
                donors.add(table["default_rva"])

            if len(donors) != 1:

                resolution.rva = None

                return refuse(
                    f"the patch sends {case} of the switch to code "
                    f"that no other case and not the default leads "
                    f"to; where that is in this build is not known"
                    if not donors
                    else
                    f"the cases that {case} of the switch is to join "
                    f"do not share their code in this build"
                )

            destination = donors.pop()

            value = jt.encode(table, destination)

            if value is None:

                resolution.rva = None

                return refuse(
                    f"no entry of the jump table at RVA "
                    f"0x{table['table_rva']:x} can lead to "
                    f"0x{destination:x} in this build"
                )

            if value == table["values"][index]:

                # Cannot be, the cases being grouped as in the base:
                # a patch file that contradicts itself
                resolution.rva = None

                return refuse(
                    f"{case} of the switch statement at RVA "
                    f"0x{anchor.rva:x} already leads where the patch "
                    f"sends it, while the other cases say the table "
                    f"is not patched; the patch does not describe "
                    f"this switch"
                )

            written.append({
                "index": index,
                "case": entry.get("case"),
                "rva": hex(table["table_rva"] + index * size),
                "original": table["values"][index].to_bytes(
                    size, "little"
                ).hex(),
                "patched": value.to_bytes(size, "little").hex(),
                "target": hex(destination),
            })

        resolution.status = ResolutionStatus.RESOLVED

        resolution.methods.append("switch_dispatch")

        resolution.details["entries"] = written

        return resolution

    def resolve_jump_tables(self, patches):
        """
        resolve_jump_table for each; two patches that end up at the
        same table are both refused (one switch of the build was taken
        for two of the patch's base).
        """

        resolutions = [self.resolve_jump_table(p) for p in patches]

        owners = {}

        for resolution in resolutions:

            if resolution.rva is not None:
                owners.setdefault(resolution.rva, []).append(resolution)

        for rva, claimants in owners.items():

            if len(claimants) < 2:
                continue

            for resolution in claimants:

                resolution.status = ResolutionStatus.AMBIGUOUS

                resolution.message = (
                    f"{len(claimants)} jump table patches resolve to "
                    f"the table at RVA 0x{rva:x}"
                )

        return resolutions

    #
    # Data patches
    #

    def _slot_by_object_signature(self, recorded, pointee):
        """
        A pointer slot inside an array of pointers (a route, a list of
        nodes) that the linker placed somewhere else in this build.

        The object is recognized by what its other slots point to: it
        is the one object of the same length in which every sibling
        slot, at the same distance from the patched slot, points to the
        same thing as in the original. Returns the slot's RVA when
        exactly one object qualifies.
        """

        import bisect

        target = self.target

        if target.map is None:
            return None

        o_pointer = target.map.o_pointer

        if recorded not in o_pointer:
            return None

        pointees = target.map.original_pointees()

        # The object: from the last address at or before the slot that
        # some pointer refers to, to the next such address
        i = bisect.bisect_right(pointees, recorded) - 1

        if i < 0 or i + 1 >= len(pointees):
            return None

        start, end = pointees[i], pointees[i + 1]

        if recorded - start > 0x1000 or end - start > 0x1000:
            return None

        slots = target.map.o_slots

        lo = bisect.bisect_left(slots, start)
        hi = bisect.bisect_left(slots, end)

        signature = []

        for sibling in slots[lo:hi]:

            if sibling == recorded:
                continue

            mapped = target.translate(o_pointer[sibling], interpolate=False)

            if mapped is not None:
                signature.append((sibling - recorded, mapped[0]))

        if len(signature) < 3:
            return None

        image = target.image

        targets = target.an.pointer_targets

        refs = target.an.pointer_refs

        matches = []

        for candidate in refs.get(pointee, []):

            first = candidate - (recorded - start)

            if first not in refs:
                continue

            # Same length: a short route is the prefix of a longer one
            j = bisect.bisect_right(targets, first)

            if j >= len(targets) or targets[j] != first + (end - start):
                continue

            if all(
                candidate + distance in image.reloc_set
                and image.pointer_at(candidate + distance) == expected
                for distance, expected in signature
            ):
                matches.append(candidate)

        if len(matches) == 1:
            return matches[0]

        return None

    def resolve_data(
        self,
        patch: DataPatch,
    ) -> Resolution:

        target = self.target

        entry = patch.entry

        name = patch.section

        patch_id = entry.get(
            "semantic_data_patch_id",
            hex(patch.file_offset),
        )

        recorded = (
            int(entry["rva"], 16)
            if entry.get("rva")
            else None
        )

        if name not in target.image.sections:

            return Resolution(
                kind="data",
                patch_id=patch_id,
                status=ResolutionStatus.NOT_FOUND,
                section=name,
                recorded_rva=recorded,
                message=f"target has no section {name}",
            )

        section = target.image.sections[name]

        base = section["virtual_address"]

        data = target.section_data(name)

        size = len(patch.original)

        evidence = {}

        #
        # An object smaller than the windows used for matching (an
        # 8-byte list the linker put between unrelated structures) has
        # neighbours that say nothing about it and differ from build to
        # build. It is located only through what refers to it.
        #

        small = bool(
            entry.get("pointer")
            and target.is_small_object(recorded)
        )

        def add(rva, score, method, sharing=1):

            if small and method not in SMALL_OBJECT_EVIDENCE:
                return

            items = evidence.setdefault(rva, [])

            # One vote per kind of evidence
            if all(m != method for _s, m, _n in items):
                items.append((score, method, sharing))

        for rva in target.locations_by_referrers(recorded):
            add(rva, REFERRER_SCORE, "address_map_referrer")

        #
        # PA-09: surrounding bytes, largest window that matches
        #

        wide_before = bytes.fromhex(
            entry.get("wide_context_before", "")
        )

        wide_after = bytes.fromhex(
            entry.get("wide_context_after", "")
        )

        weak_before = bytes.fromhex(
            entry.get("weak_context_before", "")
        )

        weak_after = bytes.fromhex(
            entry.get("weak_context_after", "")
        )

        for haystack, cbefore, cafter, middle, factor, method in (
            (
                data,
                wide_before,
                wide_after,
                patch.original,
                1.0,
                "context",
            ),
            (
                target.masked_section(name),
                weak_before,
                weak_after,
                size,
                WEAK_DATA_CONTEXT_FACTOR,
                "weak_context",
            ),
        ):

            if not cbefore and not cafter:
                continue

            for window in sorted(DATA_CONTEXT_SCORES, reverse=True):

                positions = find_occurrences(
                    haystack,
                    cbefore[-window:],
                    middle,
                    cafter[:window],
                )

                if not positions:
                    continue

                for position in positions:
                    add(
                        base + position,
                        DATA_CONTEXT_SCORES[window] * factor,
                        f"{method}_{window}",
                        len(positions),
                    )

                break

        #
        # The address map
        #

        mapped = target.translate(recorded)

        if mapped is not None:
            add(mapped[0], mapped[2], "address_map_" + mapped[1])

        #
        # The object the patch lies in, found through what refers to
        # it. A pointer inside it is then the slot of that object
        # pointing to the same thing, wherever the slot is now.
        #

        pointer = entry.get("pointer")

        expected_pointee = None

        if pointer and pointer.get("original"):

            expected_pointee = target.resolve_address(
                pointer["original"]
            )

        described = entry.get("object")

        start = (
            target.translate(
                int(described["start_rva"], 16),
                interpolate=False,
            )
            if described
            else None
        )

        if start is not None and start[1] != "object_offset":

            add(
                start[0] + described["offset"],
                OBJECT_OFFSET_SCORE,
                "object_offset",
            )

            if expected_pointee is not None:

                end = target.object_end(start[0])

                slots = [
                    slot
                    for slot in target.an.pointer_refs.get(
                        expected_pointee[0], []
                    )
                    if start[0] <= slot < end
                ]

                for slot in slots:

                    add(
                        slot,
                        OBJECT_MEMBER_SCORE,
                        "object_member",
                        len(slots),
                    )

        if expected_pointee is not None and recorded is not None:

            slot = self._slot_by_object_signature(
                recorded,
                expected_pointee[0],
            )

            if slot is not None:
                add(
                    slot,
                    OBJECT_SIGNATURE_SCORE,
                    "address_map_object_signature",
                )

        #
        # PA-10: strings next to the data
        #

        strings = entry.get("string_association") or {}

        for key in (
            "inside_string",
            "preceding_string",
            "following_string",
        ):

            described = strings.get(key)

            if not described:
                continue

            rva = target.find_string(
                name,
                described["string"],
                described["encoding"],
            )

            if rva is not None:

                # delta = string offset - patch offset
                add(
                    rva - described["delta"],
                    STRING_ANCHOR_SCORE,
                    "string_anchor",
                )

        #
        # Code that takes an address at or just before the data
        #

        code_refs = entry.get("code_refs")

        if code_refs:

            for reference in code_refs.get("referenced_by", []):

                address = target._address_taken_at(reference)

                if address is not None and not (
                    small and code_refs["delta"]
                ):
                    add(
                        address + code_refs["delta"],
                        CODE_REFERENCE_SCORE,
                        "code_reference",
                    )

        #
        # PA-11: relocated pointers next to the data, recognized by
        # what they point to
        #

        relocations = entry.get("relocation_association") or {}

        for key in (
            "preceding_relocation",
            "following_relocation",
        ):

            described = relocations.get(key)

            if not described:
                continue

            pointee = target.resolve_address(
                described.get("points_to")
            )

            if pointee is None:
                continue

            slots = [
                slot
                for slot in target.an.pointer_refs.get(pointee[0], [])
                if base <= slot < base + len(data)
            ]

            for slot in slots:

                # delta = slot - patch
                add(
                    slot - described["delta"],
                    RELOCATION_ANCHOR_SCORE,
                    # The two anchors are separate pieces of evidence
                    "relocation_anchor"
                    if key == "preceding_relocation"
                    else "relocation_anchor_after",
                    len(slots),
                )

        #
        # Hard requirement: the bytes to be replaced are really there.
        #

        verified = {}
        already_patched = {}

        new_pointee = None

        if (
            pointer
            and pointer.get("patched")
            and not pointer["patched"].get("internal")
        ):
            new_pointee = target.resolve_address(pointer["patched"])

        for rva, items in evidence.items():

            offset = rva - base

            if offset < 0 or offset + size > len(data):
                continue

            actual = data[offset:offset + size]

            is_slot = rva in target.image.reloc_set

            if (
                is_slot
                and new_pointee is not None
                and target.image.pointer_at(rva) == new_pointee[0]
            ):

                # This build already points the slot where the patch
                # would point it
                already_patched[rva] = items

            elif pointer and pointer.get("original"):

                #
                # A pointer: it must be one here too, to the same
                # thing. Its bytes differ from build to build.
                #

                if not is_slot:
                    continue

                if expected_pointee is not None:

                    if target.image.pointer_at(rva) != expected_pointee[0]:
                        continue

                    items = items + [(POINTEE_SCORE, "pointee", 1)]

                verified[rva] = items

            elif pointer and is_slot:

                # Plain bytes in the original, a pointer here
                continue

            elif actual == patch.original:
                verified[rva] = items

            elif actual == patch.patched:
                already_patched[rva] = items

        resolution = self._decide(
            "data",
            patch_id,
            name,
            recorded,
            verified,
            already_patched,
        )

        if (
            resolution.status is ResolutionStatus.NOT_FOUND
            and evidence
            and not already_patched
        ):
            resolution.message = (
                "candidate locations do not contain the "
                "original bytes"
            )

        return resolution
