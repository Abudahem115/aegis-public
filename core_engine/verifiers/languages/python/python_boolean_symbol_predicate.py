"""Create one Boolean-symbol predicate from exact local Data Flow."""

from tree_sitter import Node

from ...constraints import PathPredicate, PathPredicateKind
from ...data_flow import FunctionDataFlow
from .python_path_predicate_fact import PythonPathPredicateFact
from .python_path_predicate_id import python_path_predicate_id


def python_boolean_symbol_predicate(
    identifier: Node,
    cfg_node_id: str,
    semantic_key: str,
    data_flow: FunctionDataFlow,
) -> PythonPathPredicateFact:
    """Bind an uninterpreted symbol to one condition evaluation.

    The symbol stands for the truth value of this condition *at this CFG node*
    -- its identity carries the node, so two conditions never share a symbol
    even when they read the same variable. It does not interpret the value.

    Every definition that may reach the identifier is carried in the symbol's
    identity, so a condition reached by a different set of definitions is a
    different symbol. Requiring exactly one used to be a precondition here; it
    gated symbol identity, not soundness. The path formula is a disjunction
    over simple paths and each condition contributes at most one literal per
    path, so no path conjunction can hold a symbol and its negation, and
    admitting more definitions cannot turn a satisfiable formula unsatisfiable.
    A use with *no* reaching definition is still refused: there is nothing to
    name the symbol after.
    """

    uses = tuple(
        value
        for value in data_flow.uses
        if value.cfg_node_id == cfg_node_id
        and value.span.start_byte == identifier.start_byte
        and value.span.end_byte == identifier.end_byte
    )
    if len(uses) != 1:
        return PythonPathPredicateFact(None, "condition_local_use_not_unique")
    definition_ids = tuple(
        sorted(
            relation.definition_id
            for relation in data_flow.reaching_definitions
            if relation.use_id == uses[0].use_id
        )
    )
    if not definition_ids:
        return PythonPathPredicateFact(
            None,
            "condition_reaching_definition_absent",
        )
    return PythonPathPredicateFact(
        PathPredicate(
            predicate_id=python_path_predicate_id(
                data_flow.definition_id,
                f"{semantic_key}|evaluation:{cfg_node_id}",
                definition_ids,
            ),
            kind=PathPredicateKind.BOOLEAN_SYMBOL,
            definition_ids=definition_ids,
            constant_value=None,
        ),
        None,
    )
