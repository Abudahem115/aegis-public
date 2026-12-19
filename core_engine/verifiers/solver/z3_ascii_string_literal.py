"""Encode every ASCII code point; raw backslash-u text must remain literal."""

from typing import Any, cast

import z3

from ...exceptions import VerifierContractError


def z3_ascii_string_literal(value: str, context: Any) -> Any:
    """Native Z3 values stay inside the caller's bounded solving session.

    The pinned StringVal wrapper passes printable backslashes through to
    Z3_mk_string, which interprets backslash-u-brace sequences. Encoding every
    character avoids this semantic aliasing; Unicode literal modeling is deferred.
    """

    if not isinstance(value, str) or not value.isascii():
        raise VerifierContractError("This prefix profile accepts ASCII literals only.")
    escaped = "".join(f"\\u{{{ord(character):x}}}" for character in value)
    return cast(Any, z3).StringVal(escaped, ctx=context)
