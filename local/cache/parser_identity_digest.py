"""Canonical identity digest for one parser/grammar combination."""

import hashlib
import json

from .constants import PARSE_CACHE_IMPLEMENTATION_VERSION


def parser_identity_digest(
    parser_name: str,
    parser_version: str,
    grammar_name: str,
    grammar_version: str,
    grammar_abi_version: int,
    ir_schema_version: str,
) -> str:
    """Bind a cache entry to the exact parser identity that produced it."""

    payload = json.dumps(
        {
            "cache_implementation_version": PARSE_CACHE_IMPLEMENTATION_VERSION,
            "grammar_abi_version": grammar_abi_version,
            "grammar_name": grammar_name,
            "grammar_version": grammar_version,
            "ir_schema_version": ir_schema_version,
            "parser_name": parser_name,
            "parser_version": parser_version,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
