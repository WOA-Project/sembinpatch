# patchmodel.py

from dataclasses import dataclass, field
from enum import Enum, auto
from typing import List, Optional


class PatchState(Enum):
    UNPATCHED = auto()
    PATCHED = auto()
    UNKNOWN = auto()


class ResolutionStatus(Enum):
    RESOLVED = "resolved"
    ALREADY_PATCHED = "already_patched"
    AMBIGUOUS = "ambiguous"
    LOW_CONFIDENCE = "low_confidence"
    NOT_FOUND = "not_found"
    SKIPPED = "skipped"
    # Left out on request: this build has no such instruction
    ABSENT = "absent"


@dataclass(slots=True)
class InstructionPatch:
    """
    Represents a single instruction replacement.
    """

    rva: int

    original: bytes
    patched: bytes

    patch_target_rva: Optional[int] = None

    # Where the patched branch goes, relative to its section
    patch_target_section: Optional[str] = None
    patch_target_offset: Optional[int] = None

    context_fingerprint: Optional[str] = None
    context_bytes_fingerprint: Optional[str] = None

    instruction_context_before: List[str] = field(default_factory=list)
    instruction_context_after: List[str] = field(default_factory=list)

    instruction_bytes_before: List[str] = field(default_factory=list)
    instruction_bytes_after: List[str] = field(default_factory=list)

    # Index into PatchDatabase.blocks, position inside that block
    block_index: int = -1
    index_in_block: int = 0

    # The instruction's full JSON entry (semantic metadata)
    entry: dict = field(default_factory=dict)

    def size(self) -> int:
        return len(self.original)


@dataclass(slots=True)
class OverlayPatch:

    contents: bytes

    original_size: int
    patched_size: int


@dataclass(slots=True)
class DataPatch:
    """
    Represents a single data modification.
    """

    file_offset: int

    original: bytes
    patched: bytes

    section: str | None = None

    # Offset inside its section; None in files without semantic data
    section_offset: int | None = None

    context_before: bytes | None = None
    context_after: bytes | None = None

    classification: str | None = None

    # The patch's full JSON entry (semantic metadata)
    entry: dict = field(default_factory=dict)


@dataclass(slots=True)
class SectionAdd:
    """
    Represents a new PE section added by the patch.
    """

    name: str

    contents: bytes

    virtual_address: int | None = None

    raw_offset: int | None = None

    virtual_size: int = 0

    raw_size: int = 0

    characteristics: int = 0


@dataclass(slots=True)
class ValidationResult:
    """
    Result of analyzing a patch operation.
    """

    state: PatchState

    location: str

    expected_original: bytes
    expected_patched: bytes

    actual: bytes

    message: str = ""


@dataclass(slots=True)
class Candidate:
    """
    One place a patch might belong, with the evidence for it.
    """

    rva: int

    confidence: float = 0.0

    methods: List[str] = field(default_factory=list)

    # (score, method, sharing): the score is divided among `sharing`
    # places that the same evidence fits equally well
    evidence: List[tuple] = field(default_factory=list)


@dataclass(slots=True)
class Resolution:
    """
    Where a patch was found in the target binary.
    """

    kind: str        # "instruction_block", "data" or "jump_table"

    patch_id: str

    status: ResolutionStatus

    section: str | None = None

    recorded_rva: int | None = None

    rva: int | None = None

    confidence: float = 0.0

    methods: List[str] = field(default_factory=list)

    # Best candidates considered, strongest first
    candidates: List[Candidate] = field(default_factory=list)

    message: str = ""

    # Not found, and the code around its place is there without it
    absent: bool = False

    # Not found, and its place holds another form of what the patch
    # writes (another destination or constant): never left out
    variant: bool = False

    # {register of the patch: register of this build} where the build
    # keeps the value in another register, and the instruction written
    registers: Optional[dict] = None

    written: Optional[str] = None

    # Kind-specific details for the report (jump table entries)
    details: Optional[dict] = None

    @property
    def resolved(self) -> bool:
        return self.status in (
            ResolutionStatus.RESOLVED,
            ResolutionStatus.ALREADY_PATCHED,
            ResolutionStatus.SKIPPED,
            ResolutionStatus.ABSENT,
        )

    @property
    def moved(self) -> bool:
        return (
            self.rva is not None
            and self.recorded_rva is not None
            and self.rva != self.recorded_rva
        )


@dataclass(slots=True)
class DataDirectory:

    index: int
    virtual_address: int
    size: int


@dataclass(slots=True)
class PatchDatabase:
    """
    Entire patch definition loaded from JSON.
    """

    format_version: int = 0

    instruction_patches: List[InstructionPatch] = field(
        default_factory=list
    )

    # Raw JSON of every instruction block, in file order
    blocks: List[dict] = field(
        default_factory=list
    )

    data_patches: List[DataPatch] = field(
        default_factory=list
    )

    # Raw JSON of every jump table patch (changed entries of the
    # table of a switch statement), in file order
    jump_tables: List[dict] = field(
        default_factory=list
    )

    sections: List[SectionAdd] = field(
        default_factory=list
    )

    preserve_sections: List[str] = field(
        default_factory=list
    )

    overlay_patch: OverlayPatch | None = None

    size_of_image: int | None = None

    data_directories: List[DataDirectory] = field(
        default_factory=list
    )

    size_of_code: int | None = None

    # Description of the original image for address translation
    address_map: dict | None = None

    # graphid record: identities of data objects in the pointer graph
    graph_identity: dict | None = None

    # Where the reference build keeps its base relocation table when
    # that is inside an added section
    relocation_table: dict | None = None

    # relocation_add / relocation_remove entries (informational: the
    # table is rebuilt from pointer patches and injected relocations)
    relocation_changes: List[dict] = field(default_factory=list)

    size_of_initialized_data: int | None = None

    size_of_uninitialized_data: int | None = None

    checksum: int | None = None

    # Header changes of sections that already exist
    section_updates: List[dict] = field(
        default_factory=list
    )

    # Fixups and layout of the added sections
    injection: dict | None = None

    original_sha256: str | None = None

    patched_sha256: str | None = None

    def instruction_count(self) -> int:
        return len(self.instruction_patches)

    def block_count(self) -> int:
        return len(self.blocks)

    def data_count(self) -> int:
        return len(self.data_patches)

    def jump_table_entry_count(self) -> int:
        return sum(len(t["entries"]) for t in self.jump_tables)

    def section_count(self) -> int:
        return len(self.sections)

    def total_operations(self) -> int:
        return (
            self.instruction_count()
            + self.data_count()
            + self.jump_table_entry_count()
            + self.section_count()
            + (1 if self.overlay_patch else 0)
        )

    def block_instructions(
        self,
        block_index: int,
    ) -> List[InstructionPatch]:

        return [
            patch
            for patch in self.instruction_patches
            if patch.block_index == block_index
        ]


@dataclass(slots=True)
class PatchAnalysis:
    """
    Aggregate state of a target binary.
    """

    unpatched: int = 0
    patched: int = 0
    unknown: int = 0

    results: List[ValidationResult] = field(
        default_factory=list
    )

    @property
    def ready_to_patch(self) -> bool:
        return (
            self.unknown == 0
            and self.unpatched > 0
        )

    @property
    def already_patched(self) -> bool:
        return (
            self.unknown == 0
            and self.unpatched == 0
            and self.patched > 0
        )

    @property
    def partially_patched(self) -> bool:
        return (
            self.unknown == 0
            and self.unpatched > 0
            and self.patched > 0
        )

    @property
    def has_unknown(self) -> bool:
        return self.unknown > 0
