"""Hard limits and layout for the local parse-result cache."""

from typing import Final

MAX_PARSE_CACHE_ENTRY_BYTES: Final[int] = 16_777_216
PARSE_CACHE_SCHEMA_VERSION: Final[str] = "aegis.local.parse-cache/1.0.0"
PARSE_CACHE_IMPLEMENTATION_VERSION: Final[str] = (
    "aegis.local.parse-cache-implementation/1.0.0"
)
