"""Cross-module identity for one named definition."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class DefinitionLocation:
    """Identify a file-local definition within a stable project module."""

    module_id: str
    definition_id: str
    qualified_name: str
