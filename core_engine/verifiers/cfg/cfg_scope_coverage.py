"""Explicit source-scope coverage for one module CFG result."""

from enum import StrEnum


class CFGScopeCoverage(StrEnum):
    """Which executable source scopes were included in CFG construction."""

    FUNCTIONS_ONLY = "functions_only"
    MODULE_AND_FUNCTIONS = "module_and_functions"
