"""Immutable collection of function CFGs for one parsed module."""

from dataclasses import dataclass

from ...parsers import LanguageId
from .cfg_scope_coverage import CFGScopeCoverage
from .function_cfg import FunctionCFG


@dataclass(frozen=True, slots=True)
class ModuleCFG:
    """Preserve project module and source provenance across CFG construction."""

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
    scope_coverage: CFGScopeCoverage
    functions: tuple[FunctionCFG, ...]
