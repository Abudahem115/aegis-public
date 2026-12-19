"""Copied source-to-definition path used during Python taint analysis."""

from dataclasses import dataclass

from ....parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class PythonTaintDefinitionPath:
    """One configured source reaching one local definition."""

    source_target_path: tuple[str, ...]
    source_span: SourceSpan
    definition_id: str
    definition_chain: tuple[str, ...]
