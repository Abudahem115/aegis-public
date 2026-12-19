"""Resolve bounded straight-line module-level source assignments."""

from ....exceptions import VerifierContractError, VerifierResourceLimitError
from ....parsers import CallExecutionKind, CallReference, ScopeOwnershipKind
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...interprocedural import CallArgumentBinding
from ...interprocedural.call_argument_binding_order_key import (
    call_argument_binding_order_key,
)
from ...interprocedural.limits import MAX_PYTHON_SYNTAX_NODES_PER_MODULE
from ...interprocedural_taint import InterproceduralTaintModuleInput
from ...taint import TaintPolicy
from .python_module_level_source_resolution import (
    PythonModuleLevelSourceResolution,
)
from .python_taint_call_order_key import python_taint_call_order_key


def resolve_python_module_level_sources(
    value: InterproceduralTaintModuleInput,
    bindings: tuple[CallArgumentBinding, ...],
    policy: TaintPolicy,
) -> tuple[PythonModuleLevelSourceResolution, ...]:
    """Copy direct/aliased module source facts and fail closed on branch ambiguity."""

    module_id = value.module_input.module.module_id
    module_bindings = tuple(
        sorted(
            (
                binding
                for binding in bindings
                if binding.caller_module_id == module_id
                and binding.caller_definition_id is None
            ),
            key=call_argument_binding_order_key,
        )
    )
    if not module_bindings:
        return ()

    snapshot = value.module_input.snapshot
    parsed_module = value.module_input.module.parsed_module
    source_targets = frozenset(policy.source_call_targets)
    source_calls = tuple(
        sorted(
            (
                call
                for call in parsed_module.calls
                if call.execution_kind is CallExecutionKind.RUNTIME
                and call.scope.kind is ScopeOwnershipKind.MODULE
                and call.target_path in source_targets
            ),
            key=python_taint_call_order_key,
        )
    )
    source_call_by_span = {call.span: call for call in source_calls}

    tree = parse_valid_python_tree(
        snapshot.content,
        snapshot.path,
        load_python_language(),
    )
    root = tree.root_node
    argument_name_by_binding_id: dict[str, str] = {}
    binding_by_argument_coordinates: dict[
        tuple[int, int], list[CallArgumentBinding]
    ] = {}
    for binding in module_bindings:
        binding_by_argument_coordinates.setdefault(
            (binding.argument_span.start_byte, binding.argument_span.end_byte), []
        ).append(binding)

    pending = [root]
    syntax_node_count = 0
    while pending:
        node = pending.pop()
        syntax_node_count += 1
        if syntax_node_count > MAX_PYTHON_SYNTAX_NODES_PER_MODULE:
            raise VerifierResourceLimitError(
                "Python module-level source syntax-node budget exceeded.",
                f"Limit: {MAX_PYTHON_SYNTAX_NODES_PER_MODULE}.",
            )
        matching_bindings = binding_by_argument_coordinates.get(
            (node.start_byte, node.end_byte), ()
        )
        if node.type == "identifier" and matching_bindings:
            name = snapshot.content[node.start_byte : node.end_byte].decode("utf-8")
            for binding in matching_bindings:
                argument_name_by_binding_id[binding.binding_id] = name
        pending.extend(reversed(node.named_children))

    bindings_by_statement_start: dict[int, list[CallArgumentBinding]] = {}
    for binding in module_bindings:
        containing_statements = tuple(
            statement
            for statement in root.named_children
            if statement.start_byte <= binding.call_span.start_byte
            and statement.end_byte >= binding.call_span.end_byte
        )
        if len(containing_statements) != 1:
            raise VerifierContractError(
                "Module-level call evidence has no unique Python statement owner.",
                f"Binding: {binding.binding_id}.",
            )
        bindings_by_statement_start.setdefault(
            containing_statements[0].start_byte, []
        ).append(binding)

    tainted_name_sources: dict[str, CallReference] = {}
    ambiguous_names: set[str] = set()
    resolutions: dict[str, PythonModuleLevelSourceResolution] = {}

    deferred_scope_types = {
        "class_definition",
        "function_definition",
        "generator_expression",
        "lambda",
        "list_comprehension",
        "set_comprehension",
        "dictionary_comprehension",
    }
    assignment_types = {
        "assignment",
        "augmented_assignment",
        "for_statement",
        "named_expression",
    }

    for statement in root.named_children:
        statement_bindings = tuple(
            sorted(
                bindings_by_statement_start.get(statement.start_byte, ()),
                key=call_argument_binding_order_key,
            )
        )
        is_straight_line_statement = statement.type == "expression_statement"
        simple_assignment = None
        if (
            statement.type == "expression_statement"
            and len(statement.named_children) == 1
        ):
            candidate = statement.named_children[0]
            if candidate.type == "assignment":
                simple_assignment = candidate

        assigned_names: set[str] = set()
        statement_has_source = False
        if statement.type not in {"function_definition", "class_definition"}:
            statement_pending = [statement]
            while statement_pending:
                current = statement_pending.pop()
                if current is not statement and current.type in deferred_scope_types:
                    continue
                current_span = source_span_from_node(current)
                if source_call_by_span.get(current_span) is not None:
                    statement_has_source = True
                if current.type in assignment_types:
                    target = current.child_by_field_name("left")
                    if target is not None:
                        target_pending = [target]
                        while target_pending:
                            target_node = target_pending.pop()
                            if target_node.type == "identifier":
                                assigned_names.add(
                                    snapshot.content[
                                        target_node.start_byte : target_node.end_byte
                                    ].decode("utf-8")
                                )
                            target_pending.extend(reversed(target_node.named_children))
                statement_pending.extend(reversed(current.named_children))

        for binding in statement_bindings:
            direct_source = source_call_by_span.get(binding.argument_span)
            argument_name = argument_name_by_binding_id.get(binding.binding_id)
            if direct_source is not None:
                resolution = PythonModuleLevelSourceResolution(
                    binding_id=binding.binding_id,
                    source_call=direct_source,
                    ambiguous=False,
                )
            elif argument_name is None:
                resolution = PythonModuleLevelSourceResolution(
                    binding_id=binding.binding_id,
                    source_call=None,
                    ambiguous=False,
                )
            elif not is_straight_line_statement and (
                argument_name in tainted_name_sources
                or argument_name in ambiguous_names
                or (statement_has_source and argument_name in assigned_names)
            ):
                resolution = PythonModuleLevelSourceResolution(
                    binding_id=binding.binding_id,
                    source_call=None,
                    ambiguous=True,
                )
            elif argument_name in tainted_name_sources:
                resolution = PythonModuleLevelSourceResolution(
                    binding_id=binding.binding_id,
                    source_call=tainted_name_sources[argument_name],
                    ambiguous=False,
                )
            else:
                resolution = PythonModuleLevelSourceResolution(
                    binding_id=binding.binding_id,
                    source_call=None,
                    ambiguous=argument_name in ambiguous_names,
                )
            resolutions[binding.binding_id] = resolution

        if simple_assignment is not None:
            target = simple_assignment.child_by_field_name("left")
            value_node = simple_assignment.child_by_field_name("right")
            if (
                target is not None
                and target.type == "identifier"
                and value_node is not None
            ):
                target_name = snapshot.content[
                    target.start_byte : target.end_byte
                ].decode("utf-8")
                rhs_sources: list[CallReference] = []
                rhs_tainted_sources: list[CallReference] = []
                rhs_is_ambiguous = False
                value_pending = [value_node]
                while value_pending:
                    current = value_pending.pop()
                    current_span = source_span_from_node(current)
                    source_call = source_call_by_span.get(current_span)
                    if source_call is not None:
                        rhs_sources.append(source_call)
                    if current.type == "identifier":
                        current_name = snapshot.content[
                            current.start_byte : current.end_byte
                        ].decode("utf-8")
                        known_source = tainted_name_sources.get(current_name)
                        if known_source is not None:
                            rhs_tainted_sources.append(known_source)
                        if current_name in ambiguous_names:
                            rhs_is_ambiguous = True
                    value_pending.extend(reversed(current.named_children))

                propagated_sources = tuple(
                    sorted(
                        set((*rhs_sources, *rhs_tainted_sources)),
                        key=python_taint_call_order_key,
                    )
                )
                if propagated_sources:
                    tainted_name_sources[target_name] = propagated_sources[0]
                    ambiguous_names.discard(target_name)
                elif rhs_is_ambiguous:
                    tainted_name_sources.pop(target_name, None)
                    ambiguous_names.add(target_name)
                else:
                    tainted_name_sources.pop(target_name, None)
                    ambiguous_names.discard(target_name)
                continue

        for assigned_name in assigned_names:
            if (
                statement_has_source
                or assigned_name in tainted_name_sources
                or assigned_name in ambiguous_names
            ):
                tainted_name_sources.pop(assigned_name, None)
                ambiguous_names.add(assigned_name)

    missing_bindings = tuple(
        binding.binding_id
        for binding in module_bindings
        if binding.binding_id not in resolutions
    )
    if missing_bindings:
        raise VerifierContractError(
            "Module-level source resolution did not cover every binding.",
            f"First missing binding: {missing_bindings[0]}.",
        )

    return tuple(resolutions[binding.binding_id] for binding in module_bindings)
