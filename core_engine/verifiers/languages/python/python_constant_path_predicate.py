"""Wrap a decided condition value as a constant path predicate.

Split out because a file here holds one function. The identity is the value
itself -- `constant:true` -- so two conditions that both fold to true are the
same predicate, which is correct: a constant carries no state to tell apart.
"""

from ...constraints import PathPredicate, PathPredicateKind
from .python_path_predicate_fact import PythonPathPredicateFact


def python_constant_path_predicate(value: bool) -> PythonPathPredicateFact:
    """Return a decided condition as a constant predicate fact."""

    return PythonPathPredicateFact(
        PathPredicate(
            predicate_id=f"constant:{str(value).lower()}",
            kind=PathPredicateKind.BOOLEAN_CONSTANT,
            definition_ids=(),
            constant_value=value,
        ),
        None,
    )
