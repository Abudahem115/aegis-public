"""Semantic evidence states, intentionally not new solver outcomes."""

from enum import StrEnum


class CodeControlStatus(StrEnum):
    SYNTAX_WITNESS = "SYNTAX_WITNESS"
    TRACE_UNREACHABLE = "TRACE_UNREACHABLE"
    UNKNOWN = "UNKNOWN"
