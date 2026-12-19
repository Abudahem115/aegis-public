"""Internal copied fragment kinds for Python command expressions."""

from enum import StrEnum


class PythonCommandFragmentKind(StrEnum):
    """One bounded semantic component with no native syntax ownership."""

    STATIC_TEXT = "static_text"
    # Static text whose exact value depends on which branch ran. Safe wherever
    # only the *presence* of text matters, and never safe where the text is
    # compared against a reviewed command template -- the caller must refuse
    # rather than compare a value it does not have.
    STATIC_TEXT_UNKNOWN = "static_text_unknown"
    RAW_TAINT = "raw_taint"
    SHLEX_QUOTED_TAINT = "shlex_quoted_taint"
