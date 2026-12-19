"""Strict UTF-8 enforcement for the Python source profile."""

from io import BytesIO
from tokenize import detect_encoding

from ....exceptions import EncodingParseError
from .constants import SOURCE_ENCODING


def decode_utf8_source(content: bytes, path: str) -> str:
    """Decode source strictly and report stable byte-offset diagnostics."""

    try:
        detected_encoding, _ = detect_encoding(BytesIO(content).readline)
    except SyntaxError as error:
        raise EncodingParseError(
            "Python source has an invalid encoding declaration.",
            f"Path: {path}; {error}.",
        ) from error
    if detected_encoding not in {SOURCE_ENCODING, "utf-8-sig"}:
        raise EncodingParseError(
            "Python source encoding is outside the supported parser profile.",
            (
                f"Path: {path}; expected UTF-8 with an optional BOM, "
                f"got {detected_encoding}."
            ),
        )

    try:
        return content.decode(SOURCE_ENCODING, errors="strict")
    except UnicodeDecodeError as error:
        raise EncodingParseError(
            "Python source is not valid UTF-8.",
            f"Path: {path}; invalid byte range: {error.start}..{error.end}.",
        ) from error
