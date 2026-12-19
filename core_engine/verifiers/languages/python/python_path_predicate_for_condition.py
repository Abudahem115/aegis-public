"""Encode one Python condition as a path predicate, or refuse it.

Four answers, tried in order, and the order is the point: each one says more
than the next.

A condition made entirely of constants is **decided**. That is not an
optimisation: `'should' not in TestParam` has an answer, and the answer settles
which paths exist. Deciding it reports a violation the constant selects and
refuses one it rules out.

A local name, or a name compared against a literal, becomes a **symbol backed
by the definitions that reach it**. That says more than an opaque boolean and
must not be weakened to one.

Anything else that the candidate's taint does not flow through becomes an
**opaque boolean**. `platform.system() == "Windows"` and `cookie in mysession
and request.cookies.get(cookie) == mysession[cookie]` are genuine runtime
questions this engine does not answer, and the honest encoding of one is a free
boolean: both branches exist and a violation on either is real. Refusing made
every path through such a condition unencodable, which is not caution -- it is
silence about a program the engine can otherwise read.

Anything else that the candidate's taint **does** flow through is refused, and
that line is what keeps the opaque encoding safe. `if '../' in bar: return` is
a guard on the value that reaches the sink: encoding it as a free boolean would
report every OWASP path-traversal sample that rejects `../`, because the arm
the guard exists to prevent would look reachable. The engine cannot evaluate
the guard, so it says so.

Encoding everything as an uninterpreted symbol would have been the smaller
change and the wrong one, for the same reason in reverse: a free boolean makes
every path satisfiable, and a tainted arm a condition can never take would be
reported. That is the shape that made `match` support a false-positive machine.
"""

from tree_sitter import Node

from ...constraints import PathPredicate, PathPredicateKind
from ...data_flow import FunctionDataFlow
from .python_boolean_symbol_predicate import python_boolean_symbol_predicate
from .python_comparison_symbol_predicate import (
    python_comparison_symbol_predicate,
)
from .python_constant_condition_value import python_constant_condition_value
from .python_constant_path_predicate import python_constant_path_predicate
from .python_expression_local_read_names import python_expression_local_read_names
from .python_path_predicate_fact import PythonPathPredicateFact


def python_path_predicate_for_condition(
    condition: Node,
    cfg_node_id: str,
    content: bytes,
    data_flow: FunctionDataFlow,
    constant_names: dict[str, tuple[int, object]] | None,
    flow_names: frozenset[str],
) -> PythonPathPredicateFact:
    """Decide, symbolise, abstract, or refuse one condition, in that order."""

    folded = python_constant_condition_value(condition, constant_names or {})
    if folded is not None:
        return python_constant_path_predicate(folded)
    if condition.type in {"true", "false"}:
        return python_constant_path_predicate(condition.type == "true")
    if condition.type in {"identifier", "keyword_identifier"}:
        return python_boolean_symbol_predicate(
            condition,
            cfg_node_id,
            "truthiness",
            data_flow,
        )
    symbol = python_comparison_symbol_predicate(
        condition, cfg_node_id, content, data_flow
    )
    if symbol is not None:
        return symbol
    if python_expression_local_read_names(condition, flow_names):
        # The condition constrains a value this candidate carries to the sink.
        # A free boolean would assert the guarded arm is reachable, which is
        # exactly what a rejection guard exists to make untrue.
        return PythonPathPredicateFact(
            None,
            "condition_constrains_the_candidate_value",
        )
    return PythonPathPredicateFact(
        PathPredicate(
            predicate_id=f"opaque:{cfg_node_id}",
            kind=PathPredicateKind.OPAQUE_CONDITION,
            definition_ids=(),
            constant_value=None,
        ),
        None,
    )

