"""Sanitize and bound one engine-supplied free-text string.

Redaction runs before truncation so a path cannot survive by sitting past
the cut, and every free-text field in this package routes through here --
making this the single place that decision is made, rather than each caller
remembering to sanitize.
"""

from .constants import MAX_EVIDENCE_STRING_CHARS
from .redact_filesystem_paths import redact_filesystem_paths


def bounded_evidence_text(value: str) -> str:
    """Return the value with paths redacted and clipped to the budget."""

    redacted = redact_filesystem_paths(value)
    if len(redacted) <= MAX_EVIDENCE_STRING_CHARS:
        return redacted
    return redacted[:MAX_EVIDENCE_STRING_CHARS] + "...[truncated]"
