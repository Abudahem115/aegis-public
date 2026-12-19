"""Language-neutral parser orchestration entry point."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..exceptions import AEGisBaseException, ParserExecutionError
from ..validation import FileSnapshot
from .file_snapshot_contract_error import file_snapshot_contract_error
from .ir import ParsedModule
from .parsed_module_contract_error import parsed_module_contract_error
from .registry import get_language_plugin

if TYPE_CHECKING:
    from .foundation import LanguageId
    from .registry import LanguageRegistry


def parse_file_snapshot(
    snapshot: FileSnapshot,
    language_id: LanguageId,
    registry: LanguageRegistry,
) -> ParsedModule:
    """Resolve and execute a plugin without knowing any concrete language."""

    snapshot_error = file_snapshot_contract_error(snapshot)
    if snapshot_error is not None:
        raise ParserExecutionError(
            "Parser input is not an internally consistent FileSnapshot.",
            snapshot_error,
        )
    plugin = get_language_plugin(registry, language_id)
    capabilities = plugin.capabilities
    if snapshot.size_bytes > capabilities.max_source_bytes:
        raise ParserExecutionError(
            "Source snapshot exceeds the selected language parser limit.",
            (
                f"Language: {language_id.value}; limit: "
                f"{capabilities.max_source_bytes}; "
                f"received: {snapshot.size_bytes}."
            ),
        )
    try:
        parsed_module = plugin.parse(snapshot)
    except AEGisBaseException:
        raise
    except Exception as error:
        raise ParserExecutionError(
            "Language plugin failed unexpectedly while parsing.",
            f"Language: {language_id.value}; error: {type(error).__name__}: {error}",
        ) from error
    contract_error = parsed_module_contract_error(
        parsed_module,
        language_id,
        expected_path=snapshot.path,
        expected_sha256=snapshot.sha256,
        expected_size_bytes=snapshot.size_bytes,
    )
    if contract_error is not None:
        raise ParserExecutionError(
            "Language plugin returned an invalid parser result.",
            contract_error,
        )
    if parsed_module.ir_schema_version != capabilities.ir_schema_version:
        raise ParserExecutionError(
            "Language plugin returned an incompatible IR schema.",
            (
                f"Declared {capabilities.ir_schema_version}, "
                f"returned {parsed_module.ir_schema_version!r}."
            ),
        )
    return parsed_module
