"""Best-effort atomic write of one parse-cache entry."""

import json
import os
import secrets
from contextlib import suppress
from pathlib import Path

from core_engine.parsers.ir import ParsedModule

from .constants import MAX_PARSE_CACHE_ENTRY_BYTES, PARSE_CACHE_SCHEMA_VERSION
from .dataclass_to_cache_payload import dataclass_to_cache_payload
from .local_cache_root import local_cache_root
from .parse_cache_entry_path import parse_cache_entry_path


def write_parse_cache_entry(
    parsed_module: ParsedModule,
    parser_identity_digest: str,
    cache_root: Path | None = None,
) -> None:
    """Write one entry; never raises -- a failed write just skips caching."""

    temporary: Path | None = None
    try:
        root = cache_root if cache_root is not None else local_cache_root()
        target = parse_cache_entry_path(
            root, parser_identity_digest, parsed_module.source_sha256
        )
        payload = json.dumps(
            {
                "schema_version": PARSE_CACHE_SCHEMA_VERSION,
                "parsed_module": dataclass_to_cache_payload(parsed_module),
            },
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if len(payload) > MAX_PARSE_CACHE_ENTRY_BYTES:
            return
        temporary = target.with_name(f".{target.name}.{secrets.token_hex(8)}.tmp")
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(temporary, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    except (OSError, RecursionError, TypeError, ValueError):
        if temporary is not None:
            with suppress(OSError):
                temporary.unlink(missing_ok=True)
