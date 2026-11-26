# validator.py

from __future__ import annotations

from constants import (
    AMBIGUITY_MARGIN,
    MIN_CONFIDENCE,
)

from patchmodel import (
    Candidate,
    PatchAnalysis,
    PatchState,
    Resolution,
    ResolutionStatus,
)

from operations import (
    PatchOperation,
)


def combine_confidence(
    scores: list[float],
) -> float:
    """
    PA-21. Confidence that a location is right given several
    independent pieces of evidence, each a probability-like score:

        1 - (1 - s1)(1 - s2)...

    One strong piece is enough; weak pieces add up but never reach 1.
    """

    remaining = 1.0

    for score in scores:

        remaining *= 1.0 - max(0.0, min(score, 1.0))

    return round(1.0 - remaining, 4)


class PatchValidator:
    """
    Decides whether a target binary may be patched.

    Byte level: every patch location holds either the original or the
    patched bytes.

    Semantic level: every patch location was found with enough
    confidence and without a close competitor.
    """

    def __init__(
        self,
        min_confidence: float = MIN_CONFIDENCE,
        ambiguity_margin: float = AMBIGUITY_MARGIN,
    ):
        self.min_confidence = min_confidence
        self.ambiguity_margin = ambiguity_margin

    #
    # Byte level
    #

    def analyze(
        self,
        image: bytearray,
        operations: list[PatchOperation],
    ) -> PatchAnalysis:

        analysis = PatchAnalysis()

        for operation in operations:

            result = operation.analyze(
                image
            )

            analysis.results.append(
                result
            )

            if result.state is PatchState.UNPATCHED:

                analysis.unpatched += 1

            elif result.state is PatchState.PATCHED:

                analysis.patched += 1

            elif result.state is PatchState.UNKNOWN:

                analysis.unknown += 1

            else:

                raise ValueError(
                    f"Unhandled patch state: {result.state!r}"
                )

        return analysis

    #
    # Semantic level
    #

    def select(
        self,
        candidates: list[Candidate],
    ) -> tuple[ResolutionStatus, Candidate | None]:
        """
        PA-07, PA-22, PA-23. Pick the best candidate, or say why none
        can be trusted.
        """

        if not candidates:
            return (ResolutionStatus.NOT_FOUND, None)

        ranked = sorted(
            candidates,
            key=lambda c: (-c.confidence, c.rva),
        )

        best = ranked[0]

        if best.confidence < self.min_confidence:
            return (ResolutionStatus.LOW_CONFIDENCE, best)

        if (
            len(ranked) > 1
            and ranked[1].confidence
            > best.confidence - self.ambiguity_margin
        ):
            return (ResolutionStatus.AMBIGUOUS, best)

        return (ResolutionStatus.RESOLVED, best)

    def rejected(
        self,
        resolutions: list[Resolution],
    ) -> list[Resolution]:

        return [
            r
            for r in resolutions
            if not r.resolved
        ]

    def may_apply(
        self,
        resolutions: list[Resolution],
    ) -> bool:

        return not self.rejected(resolutions)
