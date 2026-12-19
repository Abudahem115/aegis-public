"""Read identifiers declared by one Python parameter node."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from .binding_identifiers_from_target import binding_identifiers_from_target


def parameter_binding_identifiers(parameter: Node) -> tuple[Node, ...]:
    """Normalize parameter declarators; exact comment trivia declares no name."""

    if parameter.type in {
        "identifier",
        "dictionary_splat_pattern",
        "list_splat_pattern",
        "tuple_pattern",
    }:
        return binding_identifiers_from_target(parameter)
    if parameter.type in {"default_parameter", "typed_default_parameter"}:
        name_node = parameter.child_by_field_name("name")
        if name_node is None:
            raise ParserExecutionError(
                "Python grammar omitted a required parameter name.",
                f"Parameter starts at byte {parameter.start_byte}.",
            )
        return binding_identifiers_from_target(name_node)
    if parameter.type == "typed_parameter":
        type_node = parameter.child_by_field_name("type")
        candidates = tuple(
            child
            for child in parameter.named_children
            if child != type_node and child.type != "comment"
        )
        if len(candidates) != 1:
            raise ParserExecutionError(
                "Python grammar returned an invalid typed parameter.",
                f"Parameter starts at byte {parameter.start_byte}.",
            )
        return binding_identifiers_from_target(candidates[0])
    if parameter.type in {"comment", "keyword_separator", "positional_separator"}:
        return ()
    raise ParserExecutionError(
        "Python binding query returned an unsupported parameter node.",
        f"Node: {parameter.type}; byte: {parameter.start_byte}.",
    )
