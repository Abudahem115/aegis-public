"""Explicit scope coverage for data-flow results."""

from enum import StrEnum


class DataFlowScopeCoverage(StrEnum):
    """Deliberately bounded lexical coverage, never implicit whole-program flow."""

    FUNCTION_LOCALS_ONLY = "function_locals_only"
