"""Fail-closed read of one parse-cache entry: a hit, or a plain miss."""

import json
from pathlib import Path
from typing import cast

from core_engine.parsers import LanguageId
from core_engine.parsers.ir import ParsedModule
from core_engine.parsers.parsed_module_contract_error import (
    parsed_module_contract_error,
)

from .cache_payload_shape_error import CachePayloadShapeError
from .cache_payload_to_dataclass import cache_payload_to_dataclass
from .constants import MAX_PARSE_CACHE_ENTRY_BYTES, PARSE_CACHE_SCHEMA_VERSION
from .local_cache_root import local_cache_root
from .parse_cache_entry_path import parse_cache_entry_path


def read_parse_cache_entry(
    source_sha256: str,
    parser_identity_digest: str,
    language_id: LanguageId,
    expected_path: str,
    expected_size_bytes: int,
    cache_root: Path | None = None,
) -> ParsedModule | None:
    """Return a validated ParsedModule on a real hit, else None -- never raises."""

    try:
        root = cache_root if cache_root is not None else local_cache_root()
        entry_path = parse_cache_entry_path(
            root, parser_identity_digest, source_sha256
        )
        with open(entry_path, "rb") as handle:
            raw = handle.read(MAX_PARSE_CACHE_ENTRY_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_PARSE_CACHE_ENTRY_BYTES:
        return None
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    document_dict = cast("dict[str, object]", document)
    if (
        document_dict.get("schema_version") != PARSE_CACHE_SCHEMA_VERSION
        or "parsed_module" not in document_dict
    ):
        return None
    try:
        candidate = cache_payload_to_dataclass(
            document_dict["parsed_module"], ParsedModule
        )
    except (CachePayloadShapeError, RecursionError, TypeError, ValueError):
        return None
    if not isinstance(candidate, ParsedModule):
        return None
    if (
        parsed_module_contract_error(
            candidate,
            language_id,
            expected_path=expected_path,
            expected_sha256=source_sha256,
            expected_size_bytes=expected_size_bytes,
        )
        is not None
    ):
        return None
    return candidate
