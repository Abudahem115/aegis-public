"""Public API for local Git working-tree change capture."""

from .attach_scan_scope_to_report import attach_scan_scope_to_report
from .capture_git_changes import capture_git_changes
from .git_capture_error import GitCaptureError
from .git_change_set import GitChangeSet

__all__ = [
    "GitCaptureError",
    "GitChangeSet",
    "attach_scan_scope_to_report",
    "capture_git_changes",
]
