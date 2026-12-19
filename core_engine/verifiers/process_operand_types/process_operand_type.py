"""The narrow proof domain deliberately does not classify arbitrary objects."""

from enum import StrEnum


class ProcessOperandType(StrEnum):
    TEXT = "TEXT"
    UNKNOWN = "UNKNOWN"
