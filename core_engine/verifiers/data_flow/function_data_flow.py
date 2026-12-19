"""Immutable reaching-definitions result for one function."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .data_flow_completeness import DataFlowCompleteness
from .reaching_definition import ReachingDefinition
from .unsupported_data_flow import UnsupportedDataFlow
from .variable_definition import VariableDefinition
from .variable_use import VariableUse


@dataclass(frozen=True, slots=True)
class FunctionDataFlow:
    """Bound local definitions, uses, and reachability to one function CFG."""

    module_id: str
    definition_id: str
    source_sha256: str
    span: SourceSpan
    completeness: DataFlowCompleteness
    definitions: tuple[VariableDefinition, ...]
    uses: tuple[VariableUse, ...]
    reaching_definitions: tuple[ReachingDefinition, ...]
    unsupported: tuple[UnsupportedDataFlow, ...]
