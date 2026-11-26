# constants.py

from enum import Enum


#
# General
#

PATCH_ENGINE_NAME = "PatchApply"
PATCH_ENGINE_VERSION = "0.1.0"


#
# Patch States
#

class PatchStateName(str, Enum):
    UNPATCHED = "unpatched"
    PATCHED = "patched"
    UNKNOWN = "unknown"


#
# Validation Results
#

class ValidationOutcome(str, Enum):
    READY_TO_PATCH = "ready_to_patch"
    ALREADY_PATCHED = "already_patched"
    PARTIALLY_PATCHED = "partially_patched"
    UNKNOWN_STATE = "unknown_state"


#
# JSON Kinds
#

JSON_KIND_INSTRUCTION_BLOCK = "arm64_instruction_block"
JSON_KIND_DATA = "data"
JSON_KIND_SECTION_ADD = "section_add"
JSON_KIND_OVERLAY = "overlay"
JSON_KIND_JUMP_TABLE = "arm64_jump_table"


#
# Patch file versions this tool can read
#

SUPPORTED_FORMAT_VERSIONS = frozenset({3})


#
# Semantic resolution
#
# Each piece of evidence for a candidate location has a score in
# [0, 1]. Independent pieces are combined as 1 - prod(1 - score).
#

# A candidate below this confidence is rejected (PA-23)
MIN_CONFIDENCE = 0.6

# The runner-up must be at least this far behind (PA-22)
AMBIGUITY_MARGIN = 0.15

# Instruction context matched at a given radius
CONTEXT_SCORES = {
    10: 0.90,
    6: 0.80,
    4: 0.70,
    2: 0.55,
}

# Context matched on one side only
ONE_SIDED_CONTEXT_FACTOR = 0.8

FUNCTION_FINGERPRINT_SCORE = 0.95
CALL_GRAPH_SCORE = 0.60
ANCHOR_SCORE = 0.50

# Data bytes matched with a surrounding window of a given size
DATA_CONTEXT_SCORES = {
    64: 0.95,
    32: 0.90,
    16: 0.85,
    8: 0.60,
    4: 0.35,
}

# Same, with relocated pointers ignored
WEAK_DATA_CONTEXT_FACTOR = 0.85

CODE_REFERENCE_SCORE = 0.90
STRING_ANCHOR_SCORE = 0.80
RELOCATION_ANCHOR_SCORE = 0.80

# Candidate lists longer than this are treated as "too many"
MAX_CANDIDATES = 64

# A patch inside a function that was matched to a changed function of
# the target, located by its instructions within that function
MATCHED_FUNCTION_SCORE = 0.75

# A patch inside a function that no rule matched, the function being
# the only unmatched one with the same matched callers and callees,
# and the patch having its recorded neighbours on both sides there
CALL_SIGNATURE_SCORE = 0.70

# The same offset inside a data object that was found through the
# pointers and instructions referring to it
OBJECT_OFFSET_SCORE = 0.65

# The slot of such an object that points to what the patch says the
# patched slot pointed to
OBJECT_MEMBER_SCORE = 0.80

# The one object of the right length whose other pointer slots all
# point to the same things as in the original
OBJECT_SIGNATURE_SCORE = 0.90

# Where the pointer that referred to the object now points, the
# pointer's own object having been found by its signature
REFERRER_SCORE = 0.90

# A pointer slot that holds, in the target, what the patch says it held
POINTEE_SCORE = 0.70


#
# Logging
#

LOG_PREFIX_INFO = "[INFO]"
LOG_PREFIX_WARN = "[WARN]"
LOG_PREFIX_ERROR = "[ERROR]"


#
# Alignment Defaults
#
# May become important when
# rebuilding sections later.
#

DEFAULT_FILE_ALIGNMENT = 0x200
DEFAULT_SECTION_ALIGNMENT = 0x1000


#
# Output States
#

REPORT_WIDTH = 64


#
# Future Relocation Types
#
# Not used yet, but they
# will be useful in V2/V3
# when we start rebuilding
# branch targets dynamically.
#

class RelocationType(str, Enum):
    ARM64_BL = "bl"
    ARM64_B = "b"

    ARM64_ADR = "adr"
    ARM64_ADRP = "adrp"

    ARM64_CBZ = "cbz"
    ARM64_CBNZ = "cbnz"

    ARM64_TBZ = "tbz"
    ARM64_TBNZ = "tbnz"


#
# Future Match Quality
#

class MatchConfidence(str, Enum):
    EXACT = "exact"
    CONTEXT = "context"
    SEMANTIC = "semantic"


#
# Exit Codes
#

EXIT_SUCCESS = 0

EXIT_LOAD_ERROR = 1
EXIT_VALIDATION_ERROR = 2
EXIT_APPLY_ERROR = 3
EXIT_INTERNAL_ERROR = 255