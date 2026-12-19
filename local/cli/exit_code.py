"""Process exit codes exposed by the local CLI."""

from enum import IntEnum


class ExitCode(IntEnum):
    """Stable categories suitable for shell and future CI integration."""

    SUCCESS = 0
    FINDINGS_PRESENT = 1
    USAGE_ERROR = 2
    VALIDATION_ERROR = 3
    PARSER_ERROR = 4
    LINKER_ERROR = 5
    VERIFICATION_INCONCLUSIVE = 6
    PATCH_ERROR = 7
    SANDBOX_ERROR = 8
    CONFIGURATION_ERROR = 9
    INTERNAL_ERROR = 10
    GIT_CAPTURE_ERROR = 11
