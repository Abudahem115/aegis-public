"""Private copied state for one Python function data-flow build."""

from dataclasses import dataclass, field

from ...data_flow import UnsupportedDataFlow, VariableDefinition, VariableUse


@dataclass(slots=True)
class PythonDataFlowBuilderState:
    """Accumulate no native Tree-sitter objects beyond the live build call."""

    function_definition_id: str
    entry_node_id: str
    local_names: frozenset[str]
    # Name -> (binding end byte, value) for every name this function binds
    # exactly once to a constant. A conditional expression is the only
    # branch in Python that the CFG does not turn into a node, so it is the
    # only branch whose condition has to be decided here rather than by the
    # path formula.
    constant_names: dict[str, tuple[int, object]] = field(
        default_factory=dict[str, tuple[int, object]]
    )
    definitions: list[VariableDefinition] = field(
        default_factory=list[VariableDefinition]
    )
    uses: list[VariableUse] = field(default_factory=list[VariableUse])
    unsupported: list[UnsupportedDataFlow] = field(
        default_factory=list[UnsupportedDataFlow]
    )
    next_definition_ordinal: int = 0
    next_use_ordinal: int = 0
