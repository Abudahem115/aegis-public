"""Explicit human decision on one verified-pending-approval patch outcome."""

from enum import StrEnum


class PatchApprovalState(StrEnum):
    """The only two dispositions a human reviewer may record."""

    APPROVED = "approved"
    REJECTED = "rejected"
