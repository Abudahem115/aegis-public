"""Fail-closed validation for Python randomness-quality contexts."""

from .python_randomness_quality_context import python_randomness_quality_context
from .randomness_quality_context import RandomnessQualityContext


def randomness_quality_context_contract_error(context: object) -> str | None:
    """Reject anything that is not the canonical Python generator context."""

    if not isinstance(context, RandomnessQualityContext):
        return f"Expected RandomnessQualityContext, got {type(context).__name__}."
    if context != python_randomness_quality_context():
        return "RandomnessQualityContext must equal the canonical Python profile."
    return None
