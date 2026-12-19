"""Assign lambda parameters to their anonymous function scope."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from ...ir import ScopeOwnership, ScopeOwnershipKind
from .make_anonymous_scope_id import make_anonymous_scope_id


def lambda_parameter_scope_ownership(parameter: Node) -> ScopeOwnership:
    """Return the anonymous lambda scope declaring a captured parameter."""

    current = parameter.parent
    while current is not None:
        if current.type == "lambda":
            parameters = current.child_by_field_name("parameters")
            if parameters is None:
                raise ParserExecutionError(
                    "Python grammar omitted lambda parameters.",
                    f"Lambda starts at byte {current.start_byte}.",
                )
            if (
                parameters.start_byte <= parameter.start_byte
                and parameter.end_byte <= parameters.end_byte
            ):
                return ScopeOwnership(
                    kind=ScopeOwnershipKind.ANONYMOUS,
                    definition_id=None,
                    scope_id=make_anonymous_scope_id(
                        current.type,
                        current.start_byte,
                    ),
                )
        current = current.parent
    raise ParserExecutionError(
        "Python lambda parameter has no owning lambda.",
        f"Parameter starts at byte {parameter.start_byte}.",
    )
