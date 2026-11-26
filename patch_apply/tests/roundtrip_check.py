# roundtrip_check.py
#
# Independent check of a semantically patched driver.
#
#   python tests/roundtrip_check.py <patch.json> <unpatched.sys> <patched.sys>
#
# patchgen is run on (unpatched, patched). If patch_apply transplanted
# the patch correctly, the edits found that way are the same edits the
# reference patch describes: the same instructions replaced by the same
# instructions, the same data bytes replaced by the same bytes, the same
# sections added. Where things are located does not enter the
# comparison, so it holds for builds in which code and data moved.

from __future__ import annotations

import collections
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

PATCHGEN = os.path.join(HERE, os.pardir, os.pardir, "patch_gen", "patchgen.py")

# Sections whose contents are regenerated for each build
REGENERATED = (".pdata", ".reloc")

_DISPLACEMENT_RE = re.compile(r"(\[[^\]]*?)#(?:0X[0-9A-F]+|\d+)(\])")


def _loose(text):
    """
    Memory displacements (offsets of globals) differ between builds.
    """

    return _DISPLACEMENT_RE.sub(
        lambda m: m.group(1) + "#D" + m.group(2),
        text,
    )


def _block_key(block):

    return tuple(
        (
            _loose(ins["canonical_original"]),
            _loose(ins["canonical_patched"]),
        )
        for ins in block["instructions"]
    )


def _pointer_side(description):

    if description is None:
        return None

    if description.get("internal"):
        return ("added", description["section"], description["section_offset"])

    kind = description.get("kind")

    if kind == "string":
        return ("string", description.get("string"))

    if kind == "import":
        return ("import", description.get("dll"), description.get("name"))

    return (kind,)


def _data_key(patch):

    pointer = patch.get("pointer")

    if pointer:
        return (
            "pointer",
            patch["section"],
            _pointer_side(pointer.get("patched")),
        )

    return ("bytes", patch["section"], patch["original"], patch["patched"])


def edits(patch_file):
    """
    The edits of a patch file, without their locations.
    """

    with open(patch_file, encoding="utf-8") as f:
        root = json.load(f)

    blocks = collections.Counter()
    data = collections.Counter()
    tables = collections.Counter()
    sections = []
    relocations = collections.Counter()

    for patch in root["patches"]:

        kind = patch["kind"]

        if kind == "arm64_instruction_block":

            blocks[_block_key(patch)] += 1

        elif kind == "data":

            if patch["section"] in REGENERATED:
                continue

            data[_data_key(patch)] += 1

        elif kind == "arm64_jump_table":

            # What the change means; the stored values are distances
            # that differ in every build
            for entry in patch["entries"]:

                tables[(
                    patch["entry_size"],
                    patch["signed"],
                    patch["count"],
                    patch["bias"],
                    entry["index"],
                    tuple(entry["same_as"]),
                    entry["to_default"],
                )] += 1

        elif kind == "section_add":

            sections.append(patch["section"])

    for relocation in (root.get("injection") or {}).get("relocations") or []:

        relocations[(
            relocation["section"],
            relocation["section_offset"],
            _pointer_side(relocation["target"])[0],
        )] += 1

    return {
        "instruction blocks": blocks,
        "data patches": data,
        "jump table entries": tables,
        "added sections": collections.Counter(sections),
        "pointers in added sections": relocations,
    }


def compare(reference, actual):
    """
    [problem text] for every edit that is in one patch and not in the
    other.
    """

    problems = []

    for name in reference:

        missing = reference[name] - actual[name]
        extra = actual[name] - reference[name]

        for key, count in list(missing.items())[:5]:
            problems.append(
                f"{name}: {count} edit(s) of the reference patch not "
                f"found in the output: {str(key)[:160]}"
            )

        for key, count in list(extra.items())[:5]:
            problems.append(
                f"{name}: {count} edit(s) in the output that the "
                f"reference patch does not have: {str(key)[:160]}"
            )

        if len(missing) > 5 or len(extra) > 5:
            problems.append(
                f"{name}: {sum(missing.values())} missing and "
                f"{sum(extra.values())} unexpected in total"
            )

    return problems


def roundtrip(reference_patch, unpatched, patched, report=None):
    """
    (problems, summary text)

    report: the JSON written by patch_apply --report. Data patches it
    lists as already present in the unpatched build are not expected
    to show up as edits.
    """

    tolerated = 0
    tolerated_blocks = 0
    tolerated_tables = 0
    left_out = 0

    if report:

        with open(report, encoding="utf-8") as f:
            resolutions = json.load(f)["resolutions"]

        tolerated = sum(
            1
            for resolution in resolutions
            if resolution["kind"] == "data"
            and resolution["status"] == "already_patched"
        )

        tolerated_blocks = sum(
            1
            for resolution in resolutions
            if resolution["kind"] == "instruction_block"
            and resolution["status"] in ("already_patched", "absent")
        )

        left_out = sum(
            1
            for resolution in resolutions
            if resolution["kind"] == "instruction_block"
            and resolution["status"] == "absent"
        )

        tolerated_tables = sum(
            1
            for resolution in resolutions
            if resolution["kind"] == "jump_table"
            and resolution["status"] == "already_patched"
        )

    with tempfile.TemporaryDirectory() as work:

        derived = os.path.join(work, "derived.json")

        result = subprocess.run(
            [sys.executable, PATCHGEN, unpatched, patched, derived],
            capture_output=True,
            text=True,
            errors="replace",
        )

        if result.returncode != 0 or not os.path.exists(derived):

            tail = (result.stdout + result.stderr).strip().splitlines()[-3:]

            return (
                ["patchgen could not diff the output: " + " | ".join(tail)],
                "",
            )

        reference = edits(reference_patch)

        actual = edits(derived)

    summary = ", ".join(
        f"{sum(counter.values())} {name}"
        for name, counter in reference.items()
    )

    missing = reference["data patches"] - actual["data patches"]

    if 0 < sum(missing.values()) <= tolerated:

        # Accounted for by "already patched" slots
        actual["data patches"] = actual["data patches"] + missing

        summary += (
            f" ({sum(missing.values())} data patch(es) were already "
            f"present in this build)"
        )

    missing = reference["instruction blocks"] - actual["instruction blocks"]

    if 0 < sum(missing.values()) <= tolerated_blocks:

        actual["instruction blocks"] = actual["instruction blocks"] + missing

        count = sum(missing.values())

        absent = min(count, left_out)

        if absent:

            summary += (
                f" ({absent} instruction patch(es) were left out: "
                f"this build does not have their instructions)"
            )

        if count > absent:

            summary += (
                f" ({count - absent} instruction patch(es) were "
                f"already present in this build)"
            )

    missing = reference["jump table entries"] - actual["jump table entries"]

    if missing and tolerated_tables:

        #
        # Entries of the tables the report says were patched already;
        # not more tables than it says
        #

        with open(reference_patch, encoding="utf-8") as f:

            sizes = sorted(
                (
                    len(patch["entries"])
                    for patch in json.load(f)["patches"]
                    if patch["kind"] == "arm64_jump_table"
                ),
                reverse=True,
            )

        if sum(missing.values()) <= sum(sizes[:tolerated_tables]):

            actual["jump table entries"] = (
                actual["jump table entries"] + missing
            )

            summary += (
                f" ({sum(missing.values())} jump table entries were "
                f"already as the patch makes them in this build)"
            )

    return compare(reference, actual), summary


def main():

    if len(sys.argv) not in (4, 5):
        print(
            "usage: roundtrip_check.py patch.json unpatched.sys "
            "patched.sys [report.json]"
        )
        return 2

    problems, summary = roundtrip(*sys.argv[1:])

    for problem in problems:
        print("  " + problem)

    print(
        f"round trip: {summary}; "
        f"{len(problems)} problem(s)"
    )

    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
