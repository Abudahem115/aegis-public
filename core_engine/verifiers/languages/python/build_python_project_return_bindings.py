"""Build project return bindings for Python modules."""

from ....exceptions import VerifierContractError, VerifierResourceLimitError
from ....parsers import CallGraph, CallResolutionStatus, LanguageId
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ...interprocedural import (
    MODULE_SCOPE_DEFINITION_ID,
    InterproceduralModuleInput,
    call_edge_id,
    call_graph_sha256,
    call_site_id,
)
from ...interprocedural_return import (
    INTERPROCEDURAL_RETURN_SCHEMA_VERSION,
    MAX_MODULES_PER_RETURN_MAP,
    MAX_RETURN_BINDINGS_PER_PROJECT,
    MAX_RETURN_UNCERTAINTIES_PER_PROJECT,
    ProjectReturnBindings,
    ReturnBinding,
    ReturnBindingCompleteness,
    ReturnBindingUncertainty,
    ReturnSite,
    project_return_bindings_id,
    return_binding_id,
    return_binding_order_key,
    return_binding_uncertainty_order_key,
    validate_project_return_bindings,
)
from .extract_python_return_sites import extract_python_return_sites
from .python_call_value_id import python_call_value_id
from .python_function_nodes import python_function_nodes


def build_python_project_return_bindings(
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
) -> ProjectReturnBindings:
    """Extract and map Python return sites to caller call edges."""

    if graph.language_id is not LanguageId.PYTHON:
        raise VerifierContractError(
            "Python return bindings builder received non-Python call graph."
        )
    if len(inputs) > MAX_MODULES_PER_RETURN_MAP:
        raise VerifierResourceLimitError(
            "Module count exceeded return map budget.",
            f"Count: {len(inputs)}, limit: {MAX_MODULES_PER_RETURN_MAP}.",
        )

    cg_digest = call_graph_sha256(graph, inputs)
    source_sha256_by_module: dict[str, str] = {}
    return_sites_by_def: dict[tuple[str, str], list[ReturnSite]] = {}
    language = load_python_language()

    for item in inputs:
        module_id = item.module.module_id
        source_sha256_by_module[module_id] = item.snapshot.sha256
        tree = parse_valid_python_tree(
            item.snapshot.content, item.snapshot.path, language
        )
        fn_nodes = python_function_nodes(tree.root_node)
        fn_nodes_by_span = {(node.start_byte, node.end_byte): node for node in fn_nodes}
        for defn in item.module.parsed_module.definitions:
            fn_node = fn_nodes_by_span.get((defn.span.start_byte, defn.span.end_byte))
            if fn_node is not None:
                sites = extract_python_return_sites(
                    fn_node,
                    module_id,
                    defn.definition_id,
                    item.snapshot.sha256,
                )
                return_sites_by_def[(module_id, defn.definition_id)] = list(sites)

    bindings: list[ReturnBinding] = []
    uncertainties: list[ReturnBindingUncertainty] = []
    is_partial = False
    selected_edges = tuple(
        edge
        for edge in graph.edges
        if edge.status is CallResolutionStatus.RESOLVED and edge.callee is not None
    )

    for edge in selected_edges:
        if edge.callee is None:
            continue
        caller_mod = edge.caller_module_id
        caller_def = edge.caller_definition_id or MODULE_SCOPE_DEFINITION_ID
        caller_sha = source_sha256_by_module.get(caller_mod, "")
        c_edge_id = call_edge_id(edge, source_sha256_by_module)
        c_site_id = call_site_id(edge, caller_sha)

        callee_mod = edge.callee.module_id
        callee_def = edge.callee.definition_id
        callee_sha = source_sha256_by_module.get(callee_mod, "")
        sites = return_sites_by_def.get((callee_mod, callee_def), [])

        call_val_id = python_call_value_id(
            caller_mod,
            caller_def,
            caller_sha,
            edge.call.span,
        )

        for site in sites:
            binding_comp = ReturnBindingCompleteness.COMPLETE
            if site.is_try_finally_enclosed:
                binding_comp = ReturnBindingCompleteness.PARTIAL
                is_partial = True
                uncertainties.append(
                    ReturnBindingUncertainty(
                        call_edge_id=c_edge_id,
                        callee_module_id=callee_mod,
                        reason="EXCEPTION_FLOW_NOT_MODELED",
                    )
                )
            elif site.is_generator:
                binding_comp = ReturnBindingCompleteness.PARTIAL
                is_partial = True
                uncertainties.append(
                    ReturnBindingUncertainty(
                        call_edge_id=c_edge_id,
                        callee_module_id=callee_mod,
                        reason="GENERATOR_RETURN_NOT_SUPPORTED",
                    )
                )

            b_id = return_binding_id(
                c_edge_id,
                cg_digest,
                callee_mod,
                callee_def,
                callee_sha,
                site.site_id,
                site.return_span,
                site.expression_span,
                caller_mod,
                caller_def,
                caller_sha,
                c_site_id,
                edge.call.span,
                call_val_id,
            )

            binding = ReturnBinding(
                binding_id=b_id,
                call_edge_id=c_edge_id,
                call_graph_digest=cg_digest,
                callee_module_id=callee_mod,
                callee_definition_id=callee_def,
                callee_source_sha256=callee_sha,
                return_site_id=site.site_id,
                return_span=site.return_span,
                returned_expression_span=site.expression_span,
                caller_module_id=caller_mod,
                caller_definition_id=caller_def,
                caller_source_sha256=caller_sha,
                call_site_id=c_site_id,
                call_span=edge.call.span,
                caller_call_value_id=call_val_id,
                completeness=binding_comp,
            )
            bindings.append(binding)

            if len(bindings) > MAX_RETURN_BINDINGS_PER_PROJECT:
                raise VerifierResourceLimitError(
                    "Return bindings count exceeded project budget.",
                    f"Count: {len(bindings)}, limit: {MAX_RETURN_BINDINGS_PER_PROJECT}.",
                )
            if len(uncertainties) > MAX_RETURN_UNCERTAINTIES_PER_PROJECT:
                raise VerifierResourceLimitError(
                    "Return uncertainties count exceeded project budget.",
                    f"Count: {len(uncertainties)}, limit: {MAX_RETURN_UNCERTAINTIES_PER_PROJECT}.",
                )

    ordered_bindings = tuple(sorted(bindings, key=return_binding_order_key))
    ordered_uncertainties = tuple(
        sorted(uncertainties, key=return_binding_uncertainty_order_key)
    )
    completeness = (
        ReturnBindingCompleteness.PARTIAL
        if is_partial or len(ordered_uncertainties) > 0
        else ReturnBindingCompleteness.COMPLETE
    )

    bindings_id = project_return_bindings_id(
        INTERPROCEDURAL_RETURN_SCHEMA_VERSION,
        cg_digest,
        ordered_bindings,
        ordered_uncertainties,
        completeness,
    )

    result = ProjectReturnBindings(
        schema_version=INTERPROCEDURAL_RETURN_SCHEMA_VERSION,
        bindings_id=bindings_id,
        call_graph_digest=cg_digest,
        bindings=ordered_bindings,
        uncertainties=ordered_uncertainties,
        completeness=completeness,
    )

    validate_project_return_bindings(result, inputs, graph)
    return result
