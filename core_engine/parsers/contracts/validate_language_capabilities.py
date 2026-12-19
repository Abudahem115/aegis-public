"""Validate one language plugin's immutable capability declaration."""

import re

from ...exceptions import InvalidLanguagePluginError
from .language_capabilities import LanguageCapabilities


def validate_language_capabilities(capabilities: LanguageCapabilities) -> None:
    """Reject malformed capability metadata before registry publication."""

    if (
        not isinstance(capabilities.ir_schema_version, str)
        or re.fullmatch(
            r"[0-9]+\.[0-9]+\.[0-9]+",
            capabilities.ir_schema_version,
        )
        is None
    ):
        raise InvalidLanguagePluginError(
            "Language plugin has an invalid IR schema version.",
            f"Expected semantic version text, got {capabilities.ir_schema_version!r}.",
        )
    suffixes = capabilities.source_suffixes
    if (
        not isinstance(suffixes, tuple)
        or not suffixes
        or any(
            not isinstance(suffix, str)
            or len(suffix) < 2
            or not suffix.startswith(".")
            or suffix != suffix.casefold()
            or any(character in suffix for character in {"/", "\\", "\x00"})
            for suffix in suffixes
        )
        or len({suffix.casefold() for suffix in suffixes}) != len(suffixes)
    ):
        raise InvalidLanguagePluginError(
            "Language plugin has invalid source suffixes.",
            "Declare a non-empty tuple of unique lowercase dot-prefixed suffixes.",
        )
    if any(
        type(value) is not bool
        for value in (
            capabilities.supports_linking,
            capabilities.supports_relative_imports,
            capabilities.models_anonymous_scopes,
        )
    ):
        raise InvalidLanguagePluginError(
            "Language plugin capabilities must use booleans.",
            "Capability flags cannot be integers, strings, or implicit truthy values.",
        )
    if (
        isinstance(capabilities.max_source_bytes, bool)
        or not isinstance(capabilities.max_source_bytes, int)
        or capabilities.max_source_bytes <= 0
    ):
        raise InvalidLanguagePluginError(
            "Language plugin has an invalid source-byte limit.",
            "max_source_bytes must be a positive integer and cannot be bool.",
        )
