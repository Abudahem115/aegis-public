"""Canonical Python sequence-bounds context constructor."""

from ...parsers import LanguageId
from .constants import SEQUENCE_BOUNDS_CONTEXT_SCHEMA_VERSION
from .sequence_bounds_context import SequenceBoundsContext


def python_sequence_bounds_context() -> SequenceBoundsContext:
    """Return the pinned Python reconstructed-list bounds context."""

    return SequenceBoundsContext(
        context_schema_version=SEQUENCE_BOUNDS_CONTEXT_SCHEMA_VERSION,
        context_id="aegis.python.sequence.reconstructed-list-length",
        context_version="1.0.0",
        language_id=LanguageId.PYTHON,
        bounds_profile="length-reconstructed-from-one-block-of-append-and-pop",
    )
