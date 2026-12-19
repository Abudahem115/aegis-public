"""Exception syntax construct kinds."""

from enum import StrEnum


class ExceptionConstructKind(StrEnum):
    """Supported exception-sensitive syntax construct kinds."""

    TRY = "TRY"
    EXCEPT = "EXCEPT"
    ELSE = "ELSE"
    FINALLY = "FINALLY"
    RAISE = "RAISE"
