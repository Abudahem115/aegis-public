"""Private shape-mismatch signal for the parse-cache (de)serializer."""


class CachePayloadShapeError(Exception):
    """Raised when a cache payload does not match the exact expected type.

    Deliberately not AEGisBaseException: this never crosses a public
    boundary. The one caller (read_parse_cache_entry) always treats it as
    a plain cache miss and falls back to a fresh parse.
    """
