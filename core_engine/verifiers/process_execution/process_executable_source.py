"""Source of the executable that will actually be selected."""

from enum import StrEnum


class ProcessExecutableSource(StrEnum):
    """Separate implicit shells, args[0], and executable= overrides."""

    IMPLICIT_SHELL = "implicit_shell"
    ARGS_FIRST_ELEMENT = "args_first_element"
    EXECUTABLE_KEYWORD = "executable_keyword"
    UNKNOWN = "unknown"
