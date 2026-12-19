"""Explicit typed reasons for exception semantic uncertainties."""

from enum import StrEnum


class ExceptionSemanticReason(StrEnum):
    """Reason enum for unmodeled exception control flow or bounded limits."""

    EXCEPTION_FLOW_NOT_MODELED = "EXCEPTION_FLOW_NOT_MODELED"
    EXCEPTION_BOUNDARY_LIMIT_REACHED = "EXCEPTION_BOUNDARY_LIMIT_REACHED"
