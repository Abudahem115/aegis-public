"""Derive the running parser's identity without hardcoding any language."""

import hashlib

from core_engine.parsers import LanguagePlugin
from core_engine.validation import FileSnapshot

from .parser_identity_digest import parser_identity_digest

_REFERENCE_CONTENT = b""


def current_parser_identity_digest(plugin: LanguagePlugin) -> str:
    """Parse one trivial snapshot once to read off the live parser identity."""

    snapshot = FileSnapshot(
        path="<aegis-parser-identity-probe>",
        content=_REFERENCE_CONTENT,
        size_bytes=len(_REFERENCE_CONTENT),
        non_empty_line_count=0,
        sha256=hashlib.sha256(_REFERENCE_CONTENT).hexdigest(),
    )
    reference = plugin.parse(snapshot)
    return parser_identity_digest(
        reference.parser_name,
        reference.parser_version,
        reference.grammar_name,
        reference.grammar_version,
        reference.grammar_abi_version,
        reference.ir_schema_version,
    )
