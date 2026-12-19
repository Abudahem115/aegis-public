"""Static resolution evidence for the effective executable."""

from enum import StrEnum


class ProcessExecutableResolution(StrEnum):
    """Avoid treating PATH lookup as a fixed trusted executable."""

    IMPLICIT_SHELL = "implicit_shell"
    ABSOLUTE_LITERAL = "absolute_literal"
    RELATIVE_LITERAL = "relative_literal"
    PATH_SEARCH_LITERAL = "path_search_literal"
    TAINTED = "tainted"
    UNKNOWN = "unknown"
