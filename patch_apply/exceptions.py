# exceptions.py


class PatchError(Exception):
    """
    Base exception for the patching framework.
    """

    pass


class PatchLoadError(PatchError):
    """
    Failed to load or parse patch data.
    """

    pass


class PatchValidationError(PatchError):
    """
    Validation failed before patch application.
    """

    pass


class PatchApplyError(PatchError):
    """
    Failed while modifying the target binary.
    """

    pass


class PatchStateError(PatchValidationError):
    """
    Binary is in an unexpected state.
    Example:
        - partially patched
        - unknown bytes encountered
    """

    pass


class PatchMismatchError(PatchValidationError):
    """
    Expected bytes were not found.
    """

    def __init__(
        self,
        location: str,
        expected: bytes,
        actual: bytes,
    ):
        self.location = location
        self.expected = expected
        self.actual = actual

        super().__init__(
            self._build_message()
        )

    def _build_message(self) -> str:
        return (
            f"Patch mismatch at {self.location} "
            f"(expected={self.expected.hex()} "
            f"actual={self.actual.hex()})"
        )


class SectionInjectionError(PatchApplyError):
    """
    Failed while creating a new PE section.
    """

    pass


class RvaResolutionError(PatchApplyError):
    """
    RVA could not be mapped to a file offset.
    """

    pass


class FileWriteError(PatchApplyError):
    """
    Failed while saving output file.
    """

    pass


class UnsupportedPatchError(PatchLoadError):
    """
    Patch contains constructs not currently supported.
    """

    pass