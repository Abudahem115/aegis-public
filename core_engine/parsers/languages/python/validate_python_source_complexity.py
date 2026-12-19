"""Apply linear syntax-complexity gates before native Python parsing."""

import token
import tokenize
from io import BytesIO

from ....exceptions import ParserResourceLimitError
from .constants import (
    MAX_PYTHON_DELIMITER_DEPTH,
    MAX_PYTHON_DOTTED_CHAIN_BYTES,
    MAX_PYTHON_DOTTED_CHAIN_SEGMENTS,
    MAX_PYTHON_INDENT_DEPTH,
    MAX_PYTHON_LINE_BYTES,
    MAX_PYTHON_POSTFIX_OPERATIONS,
    MAX_PYTHON_TOKENS,
)


def validate_python_source_complexity(content: bytes, path: str) -> None:
    """Reject parser-amplifying token shapes using one bounded linear pass."""

    if any(len(line) > MAX_PYTHON_LINE_BYTES for line in content.splitlines()):
        raise ParserResourceLimitError(
            "Python physical-line byte limit exceeded.",
            f"Path: {path}; limit: {MAX_PYTHON_LINE_BYTES} bytes.",
        )
    token_count = 0
    delimiter_depth = 0
    indent_depth = 0
    dotted_segments = 0
    dotted_bytes = 0
    previous_was_name = False
    previous_significant_type = token.ENDMARKER
    previous_significant_text = ""
    postfix_operations = 0
    expecting_dotted_name = False
    try:
        tokens = tokenize.tokenize(BytesIO(content).readline)
        for current in tokens:
            token_count += 1
            if token_count > MAX_PYTHON_TOKENS:
                raise ParserResourceLimitError(
                    "Python token-count limit exceeded.",
                    f"Path: {path}; limit: {MAX_PYTHON_TOKENS} tokens.",
                )
            if current.type == token.INDENT:
                indent_depth += 1
                if indent_depth > MAX_PYTHON_INDENT_DEPTH:
                    raise ParserResourceLimitError(
                        "Python indentation-depth limit exceeded.",
                        f"Path: {path}; limit: {MAX_PYTHON_INDENT_DEPTH} levels.",
                    )
            elif current.type == token.DEDENT:
                indent_depth = max(indent_depth - 1, 0)
            if current.type == token.OP and current.string in "([{":
                delimiter_depth += 1
                if delimiter_depth > MAX_PYTHON_DELIMITER_DEPTH:
                    raise ParserResourceLimitError(
                        "Python delimiter-depth limit exceeded.",
                        f"Path: {path}; limit: {MAX_PYTHON_DELIMITER_DEPTH} levels.",
                    )
            elif current.type == token.OP and current.string in ")]}":
                delimiter_depth = max(delimiter_depth - 1, 0)

            if current.type in {token.NEWLINE, token.ENDMARKER} or (
                current.type == token.OP and current.string == ";"
            ):
                postfix_operations = 0
            elif current.type == token.OP and (
                (
                    current.string in {"(", "["}
                    and (
                        previous_significant_type
                        in {token.NAME, token.NUMBER, token.STRING}
                        or previous_significant_text in {")", "]"}
                    )
                )
                or (
                    current.string == "."
                    and (
                        previous_significant_type
                        in {token.NAME, token.NUMBER, token.STRING}
                        or previous_significant_text in {")", "]"}
                    )
                )
            ):
                postfix_operations += 1
                if postfix_operations > MAX_PYTHON_POSTFIX_OPERATIONS:
                    raise ParserResourceLimitError(
                        "Python postfix-operation limit exceeded.",
                        f"Path: {path}; limit: {MAX_PYTHON_POSTFIX_OPERATIONS} operations.",
                    )

            if current.type == token.NAME:
                if expecting_dotted_name:
                    dotted_segments += 1
                    dotted_bytes += 1 + len(current.string.encode("utf-8"))
                else:
                    dotted_segments = 1
                    dotted_bytes = len(current.string.encode("utf-8"))
                previous_was_name = True
                expecting_dotted_name = False
                if dotted_segments > MAX_PYTHON_DOTTED_CHAIN_SEGMENTS:
                    raise ParserResourceLimitError(
                        "Python dotted-name segment limit exceeded.",
                        (
                            f"Path: {path}; limit: "
                            f"{MAX_PYTHON_DOTTED_CHAIN_SEGMENTS} segments."
                        ),
                    )
                if dotted_bytes > MAX_PYTHON_DOTTED_CHAIN_BYTES:
                    raise ParserResourceLimitError(
                        "Python dotted-name byte limit exceeded.",
                        f"Path: {path}; limit: {MAX_PYTHON_DOTTED_CHAIN_BYTES} bytes.",
                    )
            elif (
                current.type == token.OP and current.string == "." and previous_was_name
            ):
                previous_was_name = False
                expecting_dotted_name = True
            elif current.type not in {
                token.COMMENT,
                token.ENCODING,
                token.NL,
                token.NEWLINE,
            }:
                dotted_segments = 0
                dotted_bytes = 0
                previous_was_name = False
                expecting_dotted_name = False
            if current.type not in {
                token.COMMENT,
                token.ENCODING,
                token.INDENT,
                token.DEDENT,
                token.NL,
            }:
                previous_significant_type = current.type
                previous_significant_text = current.string
    except (IndentationError, SyntaxError, tokenize.TokenError):
        return
