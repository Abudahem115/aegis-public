"""Comprehension construct kinds."""

from enum import StrEnum


class ComprehensionKind(StrEnum):
    """Categories of comprehension and generator constructs."""

    LIST = "LIST"
    SET = "SET"
    DICT = "DICT"
    GENERATOR = "GENERATOR"
