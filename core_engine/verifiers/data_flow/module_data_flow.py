"""Immutable data-flow collection for one CFG module."""

from dataclasses import dataclass

from ...parsers import LanguageId
from .data_flow_scope_coverage import DataFlowScopeCoverage
from .function_data_flow import FunctionDataFlow


@dataclass(frozen=True, slots=True)
class ModuleDataFlow:
    """Preserve source, parser, CFG, and data-flow provenance."""

    data_flow_schema_version: str
    cfg_schema_version: str
    module_id: str
    path: str
    source_sha256: str
    language_id: LanguageId
    parser_name: str
    parser_version: str
    grammar_name: str
    grammar_version: str
    grammar_abi_version: int
    scope_coverage: DataFlowScopeCoverage
    functions: tuple[FunctionDataFlow, ...]
