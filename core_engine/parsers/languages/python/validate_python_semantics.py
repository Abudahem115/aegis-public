"""Reject source that CPython cannot compile without executing it."""

from ....exceptions import ParserExecutionError, SyntaxParseError


def validate_python_semantics(content: bytes, path: str) -> None:
    """Compile and discard a code object to run syntax/symbol-table checks."""

    try:
        compile(
            content,
            path,
            "exec",
            flags=0,
            dont_inherit=True,
            optimize=0,
        )
    except SyntaxError as error:
        raise SyntaxParseError(
            "Python source fails semantic syntax validation.",
            (
                f"Path: {path}; line: {max((error.lineno or 1) - 1, 0)}; "
                f"column: {max((error.offset or 1) - 1, 0)}; {error.msg}."
            ),
        ) from error
    except (MemoryError, OverflowError, RecursionError, ValueError) as error:
        raise ParserExecutionError(
            "Python semantic syntax validation could not complete.",
            f"Path: {path}; {error}.",
        ) from error
