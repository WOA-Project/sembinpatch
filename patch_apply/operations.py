# operations.py

from __future__ import annotations

from abc import ABC
from abc import abstractmethod

from patchmodel import (
    DataPatch,
    InstructionPatch,
    PatchState,
    ValidationResult,
)

from utils import (
    format_offset,
    format_rva,
)


def classify_bytes(
    actual: bytes,
    original: bytes,
    patched: bytes,
) -> PatchState:

    if actual == original:
        return PatchState.UNPATCHED

    if actual == patched:
        return PatchState.PATCHED

    return PatchState.UNKNOWN


class PatchOperation(ABC):
    """
    One in-place byte replacement at a known file offset.
    """

    file_offset: int
    original: bytes
    patched: bytes

    @abstractmethod
    def location(self) -> str:
        pass

    def analyze(
        self,
        image: bytearray,
    ) -> ValidationResult:

        actual = bytes(
            image[
                self.file_offset:
                self.file_offset +
                len(self.original)
            ]
        )

        return ValidationResult(
            state=classify_bytes(
                actual,
                self.original,
                self.patched,
            ),
            location=self.location(),
            expected_original=self.original,
            expected_patched=self.patched,
            actual=actual,
        )

    def apply(
        self,
        image: bytearray,
    ) -> None:

        image[
            self.file_offset:
            self.file_offset +
            len(self.patched)
        ] = self.patched


class InstructionPatchOperation(
    PatchOperation
):

    def __init__(
        self,
        patch: InstructionPatch,
        file_offset: int,
        rva: int | None = None,
        patched: bytes | None = None,
    ):
        """
        rva and patched override the recorded ones when the instruction
        was found somewhere else and its branch had to be re-encoded.
        """

        self.patch = patch
        self.file_offset = file_offset
        self.rva = patch.rva if rva is None else rva
        self.original = patch.original
        self.patched = (
            patch.patched
            if patched is None
            else patched
        )

    def location(self) -> str:
        return format_rva(self.rva)


class TableEntryOperation(
    PatchOperation
):
    """
    One entry of a switch statement's jump table.
    """

    def __init__(
        self,
        file_offset: int,
        original: bytes,
        patched: bytes,
        rva: int | None = None,
    ):

        self.file_offset = file_offset
        self.original = original
        self.patched = patched
        self.rva = rva

    def location(self) -> str:

        if self.rva is not None:
            return format_rva(self.rva)

        return format_offset(self.file_offset)


class DataPatchOperation(
    PatchOperation
):

    def __init__(
        self,
        patch: DataPatch,
        file_offset: int | None = None,
        original: bytes | None = None,
        patched: bytes | None = None,
    ):
        """
        original and patched override the recorded bytes for a pointer
        whose value depends on the layout of the target.
        """

        self.patch = patch
        self.file_offset = (
            patch.file_offset
            if file_offset is None
            else file_offset
        )
        self.original = (
            patch.original if original is None else original
        )
        self.patched = (
            patch.patched if patched is None else patched
        )

    def location(self) -> str:
        return format_offset(self.file_offset)
