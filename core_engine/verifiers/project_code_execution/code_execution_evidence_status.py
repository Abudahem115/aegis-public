"""Identity/argument selection states, deliberately not solver outcomes."""

from enum import StrEnum


class CodeExecutionEvidenceStatus(StrEnum):
    """An identity-bound candidate still needs cross-function constraint proof."""

    IDENTITY_BOUND = "IDENTITY_BOUND"
    UNKNOWN = "UNKNOWN"
    NOT_CODE_ARGUMENT = "NOT_CODE_ARGUMENT"
