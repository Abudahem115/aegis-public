"""Perform a no-project diagnostic of the installed parser stack."""

import hashlib
import sys
from typing import Any

from core_engine.parsers import LanguageId, parse_file_snapshot
from core_engine.validation import FileSnapshot

from .create_default_language_registry import create_default_language_registry
from .get_cli_version import get_cli_version


def run_doctor_checks() -> dict[str, Any]:
    """Exercise the real Python plugin so ABI and manifest checks cannot be skipped."""

    content = b"probe = 1\n"
    snapshot = FileSnapshot(
        path="<aegis-doctor>/probe.py",
        content=content,
        size_bytes=len(content),
        non_empty_line_count=1,
        sha256=hashlib.sha256(content).hexdigest(),
    )
    registry = create_default_language_registry()
    parsed_module = parse_file_snapshot(snapshot, LanguageId.PYTHON, registry)
    return {
        "status": "passed",
        "aegis_version": get_cli_version(),
        "python_version": ".".join(str(part) for part in sys.version_info[:3]),
        "registered_languages": sorted(
            language_id.value for language_id in registry.plugins
        ),
        "python_parser": {
            "parser_name": parsed_module.parser_name,
            "parser_version": parsed_module.parser_version,
            "grammar_name": parsed_module.grammar_name,
            "grammar_version": parsed_module.grammar_version,
            "grammar_abi_version": parsed_module.grammar_abi_version,
            "ir_schema_version": parsed_module.ir_schema_version,
            "probe_sha256": parsed_module.source_sha256,
        },
    }
