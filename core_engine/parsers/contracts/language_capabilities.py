"""Immutable capability declaration for one language plugin."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class LanguageCapabilities:
    """Describe the stable parser/linker features exposed by a plugin."""

    ir_schema_version: str
    source_suffixes: tuple[str, ...]
    supports_linking: bool
    supports_relative_imports: bool
    models_anonymous_scopes: bool
    max_source_bytes: int
