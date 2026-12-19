"""Static execution semantics for one parsed call expression."""

from enum import StrEnum


class CallExecutionKind(StrEnum):
    """Whether Python evaluates a syntactic call normally or lazily."""

    RUNTIME = "runtime"
    POSTPONED_ANNOTATION = "postponed_annotation"
    LAZY_TYPE_EXPRESSION = "lazy_type_expression"
