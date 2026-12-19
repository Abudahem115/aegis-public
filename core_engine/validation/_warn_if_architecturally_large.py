"""Emit the configurable architectural file-size warning."""

import warnings

from ..exceptions import ArchitecturalQualityWarning
from .file_snapshot import FileSnapshot


def _warn_if_architecturally_large(snapshot: FileSnapshot, max_line_count: int) -> None:
    """Warn when a snapshot crosses the configured non-empty-line threshold."""
    if max_line_count == 0 or snapshot.non_empty_line_count <= max_line_count:
        return

    warning_details = (
        f"File:               {snapshot.path}\n"
        f"Detected:           {snapshot.non_empty_line_count:,} non-empty physical lines\n"
        f"Configured limit:   {max_line_count:,} non-empty physical lines\n"
        "Policy mode:        Warning\n\n"
        "Context:\n"
        "  • This is a configurable architectural screening threshold.\n"
        "  • Exceeding it does not prove a vulnerability or solver failure.\n"
        "  • Complexity, CFG size, and solver cost remain separate metrics.\n\n"
        "Recommended action:\n"
        "  Review whether the file combines unrelated responsibilities."
    )
    warnings.warn(
        ArchitecturalQualityWarning(
            message="File exceeds the configured architectural screening threshold.",
            details=warning_details,
        ),
        stacklevel=2,
    )
