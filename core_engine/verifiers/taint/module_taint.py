"""Immutable taint collection for one data-flow module."""

from dataclasses import dataclass

from ...parsers import LanguageId
from .function_taint import FunctionTaint
from .taint_scope_coverage import TaintScopeCoverage


@dataclass(frozen=True, slots=True)
class ModuleTaint:
    """Preserve policy, source, parser, CFG, and data-flow provenance."""

    taint_schema_version: str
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
    policy_id: str
    policy_version: str
    policy_sha256: str
    scope_coverage: TaintScopeCoverage
    functions: tuple[FunctionTaint, ...]
