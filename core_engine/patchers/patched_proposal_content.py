"""Compute the exact bytes a proposal produces, in one place.

Applying a proposal and checking that an attempt applied it must agree to the
byte. Both used to rebuild the content themselves; with an optional import that
would be two implementations of the same edit, so both now call this.

The span is replaced first. The import, when there is one, is then inserted at
an offset that precedes the span, so the span's own offsets stay valid for the
replacement. An import that would have to go after the span, or that the
module cannot take safely, makes the proposal unapplicable (None).
"""

from ..parsers import LanguageId
from .contracts.patch_proposal import PatchProposal
from .languages.python.python_import_insertion_offset import (
    python_import_insertion_offset,
)


def patched_proposal_content(proposal: PatchProposal) -> bytes | None:
    """Return the patched module bytes, or None when the edit cannot be applied."""

    span = proposal.target_span
    original = proposal.source_snapshot.content
    try:
        replacement = proposal.replacement_source.encode(proposal.module.parsed_module.encoding)
    except (LookupError, UnicodeError):
        return None
    if proposal.required_import is None:
        return original[: span.start_byte] + replacement + original[span.end_byte :]
    if proposal.language_id is not LanguageId.PYTHON:
        return None
    offset = python_import_insertion_offset(original, proposal.source_snapshot.path, proposal.required_import)
    if offset is None:
        return original[: span.start_byte] + replacement + original[span.end_byte :]
    if offset < 0 or offset > span.start_byte:
        return None
    newline = b"\r\n" if original.count(b"\r\n") * 2 > original.count(b"\n") else b"\n"
    statement = f"import {proposal.required_import}".encode() + newline
    return (
        original[:offset]
        + statement
        + original[offset : span.start_byte]
        + replacement
        + original[span.end_byte :]
    )
