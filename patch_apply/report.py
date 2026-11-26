# report.py

from __future__ import annotations

import json

from constants import (
    REPORT_WIDTH,
)

from patchmodel import (
    PatchAnalysis,
    PatchDatabase,
    PatchState,
    Resolution,
    ResolutionStatus,
)


def _hex(value):
    return "-" if value is None else f"0x{value:x}"


class ReportGenerator:

    @staticmethod
    def separator() -> str:
        return "=" * REPORT_WIDTH

    @staticmethod
    def heading(title: str) -> list[str]:
        return [
            title,
            ReportGenerator.separator(),
            "",
        ]

    @staticmethod
    def patch_summary(
        db: PatchDatabase,
    ) -> str:

        lines = ReportGenerator.heading("Patch Summary")

        lines.append(
            f"Instruction Patches : "
            f"{db.instruction_count()} "
            f"in {db.block_count()} blocks"
        )

        lines.append(
            f"Data Patches        : "
            f"{db.data_count()}"
        )

        if db.jump_tables:

            lines.append(
                f"Jump Table Entries  : "
                f"{db.jump_table_entry_count()} "
                f"in {len(db.jump_tables)} tables"
            )

        lines.append(
            f"Section Adds        : "
            f"{db.section_count()}"
        )

        lines.append(
            f"Total Operations    : "
            f"{db.total_operations()}"
        )

        return "\n".join(lines)

    @staticmethod
    def analysis_summary(
        analysis: PatchAnalysis,
    ) -> str:

        lines = ReportGenerator.heading("Target Analysis")

        lines.append(
            f"Unpatched : "
            f"{analysis.unpatched}"
        )

        lines.append(
            f"Patched   : "
            f"{analysis.patched}"
        )

        lines.append(
            f"Unknown   : "
            f"{analysis.unknown}"
        )

        lines.append("")

        lines.extend(ReportGenerator.heading("Result"))

        if analysis.has_unknown:

            lines.append(
                "UNKNOWN STATE"
            )

        elif analysis.ready_to_patch and not analysis.patched:

            lines.append(
                "READY TO PATCH"
            )

        elif analysis.already_patched:

            lines.append(
                "ALREADY PATCHED"
            )

        elif analysis.partially_patched:

            lines.append(
                "PARTIALLY PATCHED"
            )

        else:

            lines.append(
                "NOTHING TO PATCH"
            )

        return "\n".join(lines)

    @staticmethod
    def validation_failures(
        analysis: PatchAnalysis,
        limit: int = 25,
    ) -> str:

        failures = [
            r
            for r in analysis.results
            if r.state == PatchState.UNKNOWN
        ]

        if not failures:
            return ""

        lines = [""] + ReportGenerator.heading(
            "Validation Failures"
        )

        for result in failures[:limit]:

            lines.append(
                f"Location : "
                f"{result.location}"
            )

            lines.append(
                f"Expected : "
                f"{result.expected_original.hex()}"
            )

            lines.append(
                f"Patched  : "
                f"{result.expected_patched.hex()}"
            )

            lines.append(
                f"Actual   : "
                f"{result.actual.hex()}"
            )

            if result.message:

                lines.append(
                    f"Message  : "
                    f"{result.message}"
                )

            lines.append("")

        if len(failures) > limit:

            lines.append(
                f"... {len(failures) - limit} "
                f"additional failures omitted ..."
            )

        return "\n".join(lines)

    @staticmethod
    def full_report(
        db: PatchDatabase,
        analysis: PatchAnalysis,
    ) -> str:

        sections = [
            ReportGenerator.patch_summary(
                db
            ),
            "",
            ReportGenerator.analysis_summary(
                analysis
            ),
        ]

        failures = (
            ReportGenerator
            .validation_failures(
                analysis
            )
        )

        if failures:
            sections.append("")
            sections.append(failures)

        return "\n".join(sections)

    #
    # Semantic resolution (PA-20, PA-24)
    #

    @staticmethod
    def resolution_summary(
        resolutions: list[Resolution],
    ) -> dict:

        summary = {
            "total": len(resolutions),
            "moved": sum(
                1
                for r in resolutions
                if r.moved
                and r.status is ResolutionStatus.RESOLVED
            ),
            "lowest_confidence": min(
                (
                    r.confidence
                    for r in resolutions
                    if r.status is ResolutionStatus.RESOLVED
                ),
                default=None,
            ),
        }

        for status in ResolutionStatus:

            summary[status.value] = sum(
                1
                for r in resolutions
                if r.status is status
            )

        methods = {}

        for r in resolutions:

            if r.status is not ResolutionStatus.RESOLVED:
                continue

            for method in r.methods:
                methods[method] = methods.get(method, 0) + 1

        summary["methods"] = dict(sorted(methods.items()))

        renamed = sum(
            1
            for r in resolutions
            if r.registers and r.status is ResolutionStatus.RESOLVED
        )

        if renamed:
            summary["registers_renamed"] = renamed

        return summary

    @staticmethod
    def resolution_report(
        resolutions: list[Resolution],
        limit: int = 25,
        verbose: bool = False,
    ) -> str:
        """
        Where each patch was found. Rejected patches are always listed;
        accepted ones only with verbose.
        """

        summary = ReportGenerator.resolution_summary(resolutions)

        lines = ReportGenerator.heading("Semantic Resolution")

        lines.append(f"Patches           : {summary['total']}")
        lines.append(f"Resolved          : {summary['resolved']}")
        lines.append(f"  at a new address: {summary['moved']}")
        lines.append(f"Already patched   : {summary['already_patched']}")
        lines.append(f"Regenerated       : {summary['skipped']}")
        lines.append(f"Ambiguous         : {summary['ambiguous']}")
        lines.append(f"Low confidence    : {summary['low_confidence']}")
        lines.append(f"Not found         : {summary['not_found']}")

        if summary["absent"]:
            lines.append(f"Absent, left out  : {summary['absent']}")

        if summary.get("registers_renamed"):
            lines.append(
                f"Registers renamed : {summary['registers_renamed']}"
            )

        if summary["lowest_confidence"] is not None:
            lines.append(
                f"Lowest confidence : "
                f"{summary['lowest_confidence']:.2f}"
            )

        if summary["methods"]:

            lines.append("")
            lines.append("Evidence used")

            for method, count in summary["methods"].items():
                lines.append(f"  {method:<26} {count}")

        rejected = [r for r in resolutions if not r.resolved]

        listed = resolutions if verbose else rejected

        if listed:

            lines.append("")

            lines.extend(
                ReportGenerator.heading(
                    "Resolutions" if verbose else "Rejected Patches"
                )
            )

            for r in listed[:limit]:

                lines.append(
                    f"{r.kind:<17} {r.patch_id}"
                )

                lines.append(
                    f"  status     : {r.status.value}"
                    + (f" ({r.message})" if r.message else "")
                )

                lines.append(
                    f"  recorded   : {r.section} "
                    f"RVA {_hex(r.recorded_rva)}"
                )

                if r.rva is not None:

                    lines.append(
                        f"  found      : RVA {_hex(r.rva)} "
                        f"confidence {r.confidence:.2f} "
                        f"[{', '.join(r.methods)}]"
                    )

                for candidate in r.candidates[1:4]:

                    lines.append(
                        f"  also       : RVA {_hex(candidate.rva)} "
                        f"confidence {candidate.confidence:.2f} "
                        f"[{', '.join(candidate.methods)}]"
                    )

                lines.append("")

            if len(listed) > limit:

                lines.append(
                    f"... {len(listed) - limit} "
                    f"more omitted ..."
                )

        return "\n".join(lines).rstrip()

    @staticmethod
    def resolution_json(
        resolutions: list[Resolution],
        extra: dict | None = None,
    ) -> str:

        document = dict(extra or {})

        document["summary"] = (
            ReportGenerator.resolution_summary(resolutions)
        )

        def extras(r):

            found = {}

            if r.registers:
                found["registers"] = r.registers
                found["written"] = r.written

            if r.details:
                found.update(r.details)

            return found

        document["resolutions"] = [
            {
                "kind": r.kind,
                "patch_id": r.patch_id,
                "status": r.status.value,
                "section": r.section,
                "recorded_rva": (
                    None
                    if r.recorded_rva is None
                    else hex(r.recorded_rva)
                ),
                "rva": None if r.rva is None else hex(r.rva),
                "confidence": r.confidence,
                "methods": r.methods,
                "message": r.message,
                "candidates": [
                    {
                        "rva": hex(c.rva),
                        "confidence": c.confidence,
                        "methods": c.methods,
                    }
                    for c in r.candidates[:8]
                ],
                **extras(r),
            }
            for r in resolutions
        ]

        return json.dumps(document, indent=2)
