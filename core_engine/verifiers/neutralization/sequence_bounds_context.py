"""Immutable context for a read whose index must name an element.

The eleventh kind, and the one that shows what a CWE means depends on the
language it is read in. CWE-125 is an out-of-bounds *read*: in C it returns
whatever the neighbouring bytes held, which is a disclosure. Python has no such
read -- `lst[5]` on a three-element list raises `IndexError` -- so the same
weakness here is a crash, and this context exists so that the difference is
recorded in the claim rather than left for a reader to assume.

The profile names how the length was established, because "in range" is not one
property. A list reconstructed statement by statement in a single block has a
length this analysis knows; a list a loop appends to does not, and no claim is
made about it either way.
"""

from dataclasses import dataclass

from ...parsers import LanguageId


@dataclass(frozen=True, slots=True)
class SequenceBoundsContext:
    """Bind an index claim to one explicit length-reconstruction profile."""

    context_schema_version: str
    context_id: str
    context_version: str
    language_id: LanguageId
    bounds_profile: str
