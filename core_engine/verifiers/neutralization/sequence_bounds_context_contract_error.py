"""Fail-closed validation for Python sequence-bounds contexts."""

from .python_sequence_bounds_context import python_sequence_bounds_context
from .sequence_bounds_context import SequenceBoundsContext


def sequence_bounds_context_contract_error(context: object) -> str | None:
    """Reject anything that is not the canonical Python bounds context."""

    if not isinstance(context, SequenceBoundsContext):
        return f"Expected SequenceBoundsContext, got {type(context).__name__}."
    if context != python_sequence_bounds_context():
        return "SequenceBoundsContext must equal the canonical Python profile."
    return None
