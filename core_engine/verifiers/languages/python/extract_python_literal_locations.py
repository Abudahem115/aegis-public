"""AST walker to extract literal attribute and container location facts and flows from Python functions."""

from tree_sitter import Node

from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...literal_location_semantics import (
    MAX_LITERAL_LOCATIONS_PER_FUNCTION,
    FunctionLiteralLocations,
    LiteralLocationCompleteness,
    LiteralLocationFlow,
    LiteralLocationUncertaintyReason,
    LiteralValueLocation,
    LocationAccessKind,
    LocationKind,
    literal_location_flow_id,
    literal_location_flow_order_key,
    literal_value_location_id,
    literal_value_location_order_key,
)


def extract_python_literal_locations(
    function_node: Node,
    module_id: str,
    definition_id: str,
    source_sha256: str,
    source_bytes: bytes,
) -> FunctionLiteralLocations:
    """Extract literal attribute and subscript locations and compute intra-procedural reaching flows."""

    body = function_node.child_by_field_name("body")
    if body is None:
        return FunctionLiteralLocations(
            definition_id=definition_id,
            locations=(),
            flows=(),
            completeness=LiteralLocationCompleteness.COMPLETE,
            uncertainty_reasons=(),
        )

    # 1. Collect all assignment LHS byte ranges to distinguish WRITE from READ
    assignment_lhs_spans: set[tuple[int, int]] = set()
    alias_assignments: list[tuple[str, str]] = []

    scan_stack: list[Node] = [body]
    while scan_stack:
        curr = scan_stack.pop()
        if (
            curr.type in {"function_definition", "class_definition"}
            and curr != function_node
        ):
            continue

        if curr.type == "assignment":
            left = curr.child_by_field_name("left")
            right = curr.child_by_field_name("right")
            if left is not None:
                assignment_lhs_spans.add((left.start_byte, left.end_byte))
                # Check for alias assignment: var = other_var
                if (
                    left.type == "identifier"
                    and right is not None
                    and right.type == "identifier"
                ):
                    lhs_name = source_bytes[left.start_byte : left.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    rhs_name = source_bytes[right.start_byte : right.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    alias_assignments.append((lhs_name, rhs_name))

        for child in reversed(curr.named_children):
            scan_stack.append(child)

    # 2. Extract all locations in source order
    locations: list[LiteralValueLocation] = []
    location_is_conditional: dict[str, bool] = {}
    limit_reached = False

    # Flatten nodes in depth-first preorder (which matches source text order)
    ordered_nodes: list[Node] = []
    traverse_stack: list[Node] = [body]
    while traverse_stack:
        curr = traverse_stack.pop()
        if (
            curr.type in {"function_definition", "class_definition"}
            and curr != function_node
        ):
            continue
        ordered_nodes.append(curr)
        for child in reversed(curr.named_children):
            traverse_stack.append(child)

    known_bases: set[str] = set()

    for node in ordered_nodes:
        if limit_reached:
            break

        # Check if node is inside a conditional construct
        is_conditional = False
        ancestor = node.parent
        while ancestor is not None and ancestor != function_node:
            if ancestor.type in {
                "if_statement",
                "for_statement",
                "while_statement",
                "try_statement",
                "with_statement",
                "match_statement",
            }:
                is_conditional = True
                break
            ancestor = ancestor.parent

        if node.type == "attribute":
            # Direct attribute: base.attribute
            if (
                node.parent is not None
                and node.parent.type == "call"
                and node.parent.child_by_field_name("function") == node
            ):
                continue

            obj_node = node.child_by_field_name("object")
            attr_node = node.child_by_field_name("attribute")
            if obj_node is None or attr_node is None:
                continue

            span = source_span_from_node(node)
            is_write = (node.start_byte, node.end_byte) in assignment_lhs_spans

            attr_name = source_bytes[attr_node.start_byte : attr_node.end_byte].decode(
                "utf-8", errors="replace"
            )

            if obj_node.type == "identifier":
                base_name = source_bytes[
                    obj_node.start_byte : obj_node.end_byte
                ].decode("utf-8", errors="replace")
                known_bases.add(base_name)

                val_span = None
                if (
                    is_write
                    and node.parent is not None
                    and node.parent.type == "assignment"
                ):
                    rhs = node.parent.child_by_field_name("right")
                    if rhs is not None:
                        val_span = source_span_from_node(rhs)

                loc_id = literal_value_location_id(
                    module_id,
                    definition_id,
                    source_sha256,
                    base_name,
                    LocationKind.ATTRIBUTE,
                    LocationAccessKind.WRITE if is_write else LocationAccessKind.READ,
                    attr_name,
                    None,
                    None,
                    span,
                    val_span,
                )
                location_is_conditional[loc_id] = is_conditional
                locations.append(
                    LiteralValueLocation(
                        location_id=loc_id,
                        module_id=module_id,
                        definition_id=definition_id,
                        source_sha256=source_sha256,
                        base_name=base_name,
                        kind=LocationKind.ATTRIBUTE,
                        access_kind=LocationAccessKind.WRITE
                        if is_write
                        else LocationAccessKind.READ,
                        attribute_name=attr_name,
                        literal_key=None,
                        literal_key_type=None,
                        span=span,
                        value_expression_span=val_span,
                        completeness=LiteralLocationCompleteness.COMPLETE,
                        uncertainty_reasons=(),
                    )
                )
            else:
                # Chained attribute access (e.g. a.b.c)
                base_text = source_bytes[
                    obj_node.start_byte : obj_node.end_byte
                ].decode("utf-8", errors="replace")
                val_span = None
                if (
                    is_write
                    and node.parent is not None
                    and node.parent.type == "assignment"
                ):
                    rhs = node.parent.child_by_field_name("right")
                    if rhs is not None:
                        val_span = source_span_from_node(rhs)

                loc_id = literal_value_location_id(
                    module_id,
                    definition_id,
                    source_sha256,
                    base_text,
                    LocationKind.ATTRIBUTE,
                    LocationAccessKind.WRITE if is_write else LocationAccessKind.READ,
                    attr_name,
                    None,
                    None,
                    span,
                    val_span,
                )
                location_is_conditional[loc_id] = is_conditional
                locations.append(
                    LiteralValueLocation(
                        location_id=loc_id,
                        module_id=module_id,
                        definition_id=definition_id,
                        source_sha256=source_sha256,
                        base_name=base_text,
                        kind=LocationKind.ATTRIBUTE,
                        access_kind=LocationAccessKind.WRITE
                        if is_write
                        else LocationAccessKind.READ,
                        attribute_name=attr_name,
                        literal_key=None,
                        literal_key_type=None,
                        span=span,
                        value_expression_span=val_span,
                        completeness=LiteralLocationCompleteness.PARTIAL,
                        uncertainty_reasons=(
                            LiteralLocationUncertaintyReason.CHAINED_LOCATION_NOT_MODELED,
                        ),
                    )
                )

            if len(locations) >= MAX_LITERAL_LOCATIONS_PER_FUNCTION:
                limit_reached = True

        elif node.type == "subscript":
            # Subscript: base[subscript]
            val_node = node.child_by_field_name("value")
            sub_node = node.child_by_field_name("subscript")
            if val_node is None or sub_node is None:
                continue

            span = source_span_from_node(node)
            is_write = (node.start_byte, node.end_byte) in assignment_lhs_spans

            base_name = source_bytes[val_node.start_byte : val_node.end_byte].decode(
                "utf-8", errors="replace"
            )

            is_simple_base = val_node.type == "identifier"
            if is_simple_base:
                known_bases.add(base_name)

            # Determine key and key type
            literal_key = None
            literal_key_type = None
            key_is_literal = False

            if sub_node.type == "string":
                # String literal: extract text without quotes
                raw_str = source_bytes[sub_node.start_byte : sub_node.end_byte].decode(
                    "utf-8", errors="replace"
                )
                if (
                    len(raw_str) >= 2
                    and (raw_str[0] in {"'", '"'})
                    and (raw_str[-1] == raw_str[0])
                ):
                    literal_key = raw_str[1:-1]
                else:
                    literal_key = raw_str
                literal_key_type = "STR"
                key_is_literal = True

            elif sub_node.type == "integer":
                literal_key = source_bytes[
                    sub_node.start_byte : sub_node.end_byte
                ].decode("utf-8", errors="replace")
                literal_key_type = "INT"
                key_is_literal = True

            elif sub_node.type == "unary_operator":
                # Handle negative integer like -1
                op = sub_node.child_by_field_name("operator")
                arg = sub_node.child_by_field_name("argument")
                if op is not None and arg is not None and arg.type == "integer":
                    op_str = source_bytes[op.start_byte : op.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    num_str = source_bytes[arg.start_byte : arg.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    literal_key = f"{op_str}{num_str}"
                    literal_key_type = "INT"
                    key_is_literal = True

            uncertainties: list[LiteralLocationUncertaintyReason] = []
            if not is_simple_base:
                uncertainties.append(
                    LiteralLocationUncertaintyReason.CHAINED_LOCATION_NOT_MODELED
                )
            if not key_is_literal:
                uncertainties.append(
                    LiteralLocationUncertaintyReason.DYNAMIC_SUBSCRIPT_KEY_NOT_MODELED
                )

            val_span = None
            if (
                is_write
                and node.parent is not None
                and node.parent.type == "assignment"
            ):
                rhs = node.parent.child_by_field_name("right")
                if rhs is not None:
                    val_span = source_span_from_node(rhs)

            loc_id = literal_value_location_id(
                module_id,
                definition_id,
                source_sha256,
                base_name,
                LocationKind.SUBSCRIPT,
                LocationAccessKind.WRITE if is_write else LocationAccessKind.READ,
                None,
                literal_key,
                literal_key_type,
                span,
                val_span,
            )
            location_is_conditional[loc_id] = is_conditional
            locations.append(
                LiteralValueLocation(
                    location_id=loc_id,
                    module_id=module_id,
                    definition_id=definition_id,
                    source_sha256=source_sha256,
                    base_name=base_name,
                    kind=LocationKind.SUBSCRIPT,
                    access_kind=LocationAccessKind.WRITE
                    if is_write
                    else LocationAccessKind.READ,
                    attribute_name=None,
                    literal_key=literal_key,
                    literal_key_type=literal_key_type,
                    span=span,
                    value_expression_span=val_span,
                    completeness=(
                        LiteralLocationCompleteness.PARTIAL
                        if uncertainties
                        else LiteralLocationCompleteness.COMPLETE
                    ),
                    uncertainty_reasons=tuple(sorted(uncertainties)),
                )
            )
            if len(locations) >= MAX_LITERAL_LOCATIONS_PER_FUNCTION:
                limit_reached = True

    # 3. Check for alias relationships among known bases
    fn_uncertainties: set[LiteralLocationUncertaintyReason] = set()
    for lhs, rhs in alias_assignments:
        if lhs in known_bases or rhs in known_bases:
            fn_uncertainties.add(
                LiteralLocationUncertaintyReason.ALIAS_RELATION_NOT_MODELED
            )

    # 4. Intra-procedural reaching flow calculation with kill semantics
    flows: list[LiteralLocationFlow] = []
    active_writes: dict[
        tuple[str, LocationKind, str | None, str | None, str | None],
        set[LiteralValueLocation],
    ] = {}

    for loc in locations:
        key = (
            loc.base_name,
            loc.kind,
            loc.attribute_name,
            loc.literal_key,
            loc.literal_key_type,
        )
        if loc.access_kind is LocationAccessKind.WRITE:
            if location_is_conditional.get(loc.location_id, False):
                # Conditional write adds to reaching writes without killing unconditionally
                active_writes.setdefault(key, set()).add(loc)
            else:
                # Unconditional write kills earlier writes for this location
                active_writes[key] = {loc}
        elif loc.access_kind is LocationAccessKind.READ:
            reaching_writes = active_writes.get(key, set())
            for reaching_write in sorted(
                reaching_writes,
                key=literal_value_location_order_key,
            ):
                f_id = literal_location_flow_id(
                    module_id,
                    definition_id,
                    source_sha256,
                    reaching_write.location_id,
                    loc.location_id,
                    loc.base_name,
                    loc.kind,
                    loc.attribute_name,
                    loc.literal_key,
                    loc.literal_key_type,
                )
                flows.append(
                    LiteralLocationFlow(
                        flow_id=f_id,
                        module_id=module_id,
                        definition_id=definition_id,
                        source_sha256=source_sha256,
                        write_location_id=reaching_write.location_id,
                        read_location_id=loc.location_id,
                        base_name=loc.base_name,
                        kind=loc.kind,
                        attribute_name=loc.attribute_name,
                        literal_key=loc.literal_key,
                        literal_key_type=loc.literal_key_type,
                    )
                )

    if limit_reached:
        sorted_locs = tuple(
            sorted(
                locations[:MAX_LITERAL_LOCATIONS_PER_FUNCTION],
                key=literal_value_location_order_key,
            )
        )
        return FunctionLiteralLocations(
            definition_id=definition_id,
            locations=sorted_locs,
            flows=(),
            completeness=LiteralLocationCompleteness.PARTIAL,
            uncertainty_reasons=(
                LiteralLocationUncertaintyReason.LITERAL_LOCATION_LIMIT_REACHED,
            ),
        )

    sorted_locs = tuple(sorted(locations, key=literal_value_location_order_key))
    sorted_flows = tuple(sorted(flows, key=literal_location_flow_order_key))

    fn_partial = bool(fn_uncertainties)
    for loc in sorted_locs:
        if loc.completeness is not LiteralLocationCompleteness.COMPLETE:
            fn_partial = True
        fn_uncertainties.update(loc.uncertainty_reasons)

    return FunctionLiteralLocations(
        definition_id=definition_id,
        locations=sorted_locs,
        flows=sorted_flows,
        completeness=(
            LiteralLocationCompleteness.PARTIAL
            if fn_partial
            else LiteralLocationCompleteness.COMPLETE
        ),
        uncertainty_reasons=tuple(sorted(fn_uncertainties)),
    )
