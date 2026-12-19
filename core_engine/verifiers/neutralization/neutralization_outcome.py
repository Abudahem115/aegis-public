"""Context-bound outcomes for neutralization analysis."""

from enum import StrEnum


class NeutralizationOutcome(StrEnum):
    """Local mechanism result, never a project or vulnerability verdict."""

    EFFECTIVE_FOR_CONTEXT = "effective_for_context"
    NOT_PRESENT = "not_present"
    INEFFECTIVE_FOR_CONTEXT = "ineffective_for_context"
    UNKNOWN = "unknown"
