"""Bounded Python implementation of M13.1 boundary mapping."""

from dataclasses import replace

from tree_sitter import Node

from ....exceptions import VerifierContractError, VerifierResourceLimitError
from ....parsers import (
    CallExecutionKind,
    CallGraph,
    CallGraphEdge,
    CallResolutionStatus,
    LanguageId,
    SymbolKind,
)
from ....parsers.languages.python.linking.link_python_modules import (
    link_python_modules,
)
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parameter_binding_identifiers import (
    parameter_binding_identifiers,
)
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....parsers.languages.python.python_resolved_call_targets import (
    PYTHON_SYNTHESIZED_CALL_TARGETS,
)
from ....parsers.languages.python.source_span_from_node import (
    source_span_from_node,
)
from ...interprocedural import (
    CallArgumentBinding,
    CallArgumentKind,
    InterproceduralCompleteness,
    InterproceduralFlow,
    InterproceduralModuleInput,
    InterproceduralModuleProvenance,
    InterproceduralUncertainty,
    ParameterKind,
    argument_value_id,
    call_argument_binding_id,
    call_edge_id,
    call_graph_sha256,
    call_site_id,
    interprocedural_flow_id,
    parameter_id,
)
from ...interprocedural.call_argument_binding_order_key import (
    call_argument_binding_order_key,
)
from ...interprocedural.constants import (
    INTERPROCEDURAL_LIMITATIONS,
    INTERPROCEDURAL_SCHEMA_VERSION,
)
from ...interprocedural.interprocedural_module_provenance_order_key import (
    interprocedural_module_provenance_order_key,
)
from ...interprocedural.interprocedural_uncertainty_order_key import (
    interprocedural_uncertainty_order_key,
)
from ...interprocedural.limits import (
    MAX_INTERPROCEDURAL_BINDINGS,
    MAX_INTERPROCEDURAL_BINDINGS_PER_CALL,
    MAX_INTERPROCEDURAL_UNCERTAINTIES,
    MAX_PYTHON_ARGUMENTS_PER_CALL,
    MAX_PYTHON_PARAMETERS_PER_FUNCTION,
    MAX_PYTHON_SYNTAX_NODES_PER_MODULE,
)
from .python_call_argument_fact import PythonCallArgumentFact
from .python_call_syntax import PythonCallSyntax
from .python_function_signature import PythonFunctionSignature
from .python_module_interprocedural_facts import (
    PythonModuleInterproceduralFacts,
)
from .python_non_comment_named_children import python_non_comment_named_children
from .python_parameter_fact import PythonParameterFact


class PythonInterproceduralMapper:
    """Normalize live syntax locally and emit only immutable neutral evidence."""

    def __init__(
        self,
        inputs: tuple[InterproceduralModuleInput, ...],
        graph: CallGraph,
    ) -> None:
        self._inputs = inputs
        self._graph = graph
        self._input_by_module_id = {value.module.module_id: value for value in inputs}
        self._source_sha256_by_module_id = {
            module_id: value.snapshot.sha256
            for module_id, value in self._input_by_module_id.items()
        }

    def build(self) -> InterproceduralFlow:
        """Map every resolved runtime edge or preserve call-scoped uncertainty."""

        if self._graph.language_id is not LanguageId.PYTHON:
            raise VerifierContractError(
                "Python interprocedural mapper received non-Python provenance."
            )
        canonical_graph = link_python_modules(
            tuple(value.module for value in self._inputs)
        )
        if canonical_graph != self._graph:
            raise VerifierContractError(
                "Supplied Python CallGraph is not the canonical linker result.",
                "Re-link the exact immutable ProjectModule inputs before mapping.",
            )
        facts_by_module_id = {
            value.module.module_id: self._module_facts(value) for value in self._inputs
        }
        definitions_by_module_id = {
            value.module.module_id: {
                definition.definition_id: definition
                for definition in value.module.parsed_module.definitions
            }
            for value in self._inputs
        }
        selected_edges = tuple(
            edge
            for edge in self._graph.edges
            if edge.status is CallResolutionStatus.RESOLVED
            and edge.call.execution_kind is CallExecutionKind.RUNTIME
        )
        evaluated_call_edge_ids: list[str] = []
        bindings: list[CallArgumentBinding] = []
        uncertainties: list[InterproceduralUncertainty] = []
        for edge in selected_edges:
            if edge.callee is None:
                raise VerifierContractError(
                    "Resolved Python call edge omitted its callee."
                )
            edge_id = call_edge_id(edge, self._source_sha256_by_module_id)
            evaluated_call_edge_ids.append(edge_id)
            callee_definition = definitions_by_module_id[edge.callee.module_id].get(
                edge.callee.definition_id
            )
            if callee_definition is None:
                raise VerifierContractError(
                    "Resolved Python call edge references an absent definition."
                )
            if callee_definition.kind is not SymbolKind.FUNCTION:
                uncertainties.append(
                    self._uncertainty(
                        edge,
                        "common.non_function_callee_mapping_unsupported",
                    )
                )
                continue
            callee_facts = facts_by_module_id[edge.callee.module_id]
            signature = next(
                (
                    value
                    for value in callee_facts.signatures
                    if value.definition_id == edge.callee.definition_id
                ),
                None,
            )
            if signature is None:
                raise VerifierContractError(
                    "Python function definition lacks copied signature provenance.",
                    f"Definition: {edge.callee.definition_id}.",
                )
            caller_facts = facts_by_module_id[edge.caller_module_id]
            call_syntax = next(
                (value for value in caller_facts.calls if value.span == edge.call.span),
                None,
            )
            if call_syntax is None:
                raise VerifierContractError(
                    "Python CallGraph edge lacks matching copied call syntax.",
                    f"Caller: {edge.caller_module_id}.",
                )
            edge_bindings, reasons = self._map_call(
                edge,
                call_syntax,
                signature,
            )
            if len(edge_bindings) > MAX_INTERPROCEDURAL_BINDINGS_PER_CALL:
                raise VerifierResourceLimitError(
                    "Python per-call boundary binding budget exceeded.",
                    f"Limit: {MAX_INTERPROCEDURAL_BINDINGS_PER_CALL}.",
                )
            bindings.extend(edge_bindings)
            uncertainties.extend(self._uncertainty(edge, reason) for reason in reasons)
        if len(bindings) > MAX_INTERPROCEDURAL_BINDINGS:
            raise VerifierResourceLimitError(
                "Python project boundary binding budget exceeded.",
                f"Limit: {MAX_INTERPROCEDURAL_BINDINGS}.",
            )
        if len(uncertainties) > MAX_INTERPROCEDURAL_UNCERTAINTIES:
            raise VerifierResourceLimitError(
                "Python project interprocedural uncertainty budget exceeded.",
                f"Limit: {MAX_INTERPROCEDURAL_UNCERTAINTIES}.",
            )
        ordered_bindings = tuple(sorted(bindings, key=call_argument_binding_order_key))
        ordered_uncertainties = tuple(
            sorted(uncertainties, key=interprocedural_uncertainty_order_key)
        )
        modules = tuple(
            sorted(
                (
                    InterproceduralModuleProvenance(
                        module_id=value.module.module_id,
                        path=value.snapshot.path,
                        source_sha256=value.snapshot.sha256,
                    )
                    for value in self._inputs
                ),
                key=interprocedural_module_provenance_order_key,
            )
        )
        result = InterproceduralFlow(
            interprocedural_schema_version=INTERPROCEDURAL_SCHEMA_VERSION,
            result_id="",
            language_id=LanguageId.PYTHON,
            call_graph_sha256=call_graph_sha256(self._graph, self._inputs),
            completeness=(
                InterproceduralCompleteness.PARTIAL
                if ordered_uncertainties
                else InterproceduralCompleteness.COMPLETE
            ),
            limitations=INTERPROCEDURAL_LIMITATIONS,
            modules=modules,
            evaluated_call_edge_ids=tuple(evaluated_call_edge_ids),
            bindings=ordered_bindings,
            uncertainties=ordered_uncertainties,
        )
        return replace(result, result_id=interprocedural_flow_id(result))

    def _module_facts(
        self,
        value: InterproceduralModuleInput,
    ) -> PythonModuleInterproceduralFacts:
        snapshot = value.snapshot
        module = value.module
        tree = parse_valid_python_tree(
            snapshot.content,
            snapshot.path,
            load_python_language(),
        )
        definitions_by_span = {
            (definition.span.start_byte, definition.span.end_byte): definition
            for definition in module.parsed_module.definitions
            if definition.kind is SymbolKind.FUNCTION
        }
        # Every `call` node must be in the parser IR and every IR call must
        # be a `call` node -- except the sinks the parser resolved onto a
        # canonical path. `mysession[cookie] = value` and a route handler's
        # `return` are recorded as calls so a policy can declare them, but
        # neither is a call boundary: there is no callee behind either and
        # nothing here could map one.
        parser_call_spans = {
            call.span
            for call in module.parsed_module.calls
            if call.target_path not in PYTHON_SYNTHESIZED_CALL_TARGETS
        }
        signatures: list[PythonFunctionSignature] = []
        calls: list[PythonCallSyntax] = []
        pending = [tree.root_node]
        syntax_node_count = 0
        while pending:
            node = pending.pop()
            syntax_node_count += 1
            if syntax_node_count > MAX_PYTHON_SYNTAX_NODES_PER_MODULE:
                raise VerifierResourceLimitError(
                    "Python interprocedural syntax-node budget exceeded.",
                    f"Limit: {MAX_PYTHON_SYNTAX_NODES_PER_MODULE}.",
                )
            if node.type == "function_definition":
                span = source_span_from_node(node)
                definition = definitions_by_span.get((span.start_byte, span.end_byte))
                if definition is None:
                    raise VerifierContractError(
                        "Python syntax function does not match parser definition IR.",
                        f"Module: {module.module_id}; byte: {span.start_byte}.",
                    )
                signatures.append(
                    self._signature(node, definition.definition_id, snapshot.content)
                )
            elif node.type == "call":
                span = source_span_from_node(node)
                if span not in parser_call_spans:
                    raise VerifierContractError(
                        "Python syntax call does not match parser call IR.",
                        f"Module: {module.module_id}; byte: {span.start_byte}.",
                    )
                calls.append(self._call_syntax(node, snapshot.content))
            pending.extend(reversed(node.named_children))
        if len(signatures) != len(definitions_by_span):
            raise VerifierContractError(
                "Python parser function coverage changed before boundary mapping.",
                f"Module: {module.module_id}.",
            )
        if len(calls) != len(parser_call_spans):
            raise VerifierContractError(
                "Python parser call coverage changed before boundary mapping.",
                f"Module: {module.module_id}.",
            )
        signatures.sort(key=lambda item: item.definition_id)
        calls.sort(key=lambda item: (item.span.start_byte, item.span.end_byte))
        return PythonModuleInterproceduralFacts(
            module_id=module.module_id,
            signatures=tuple(signatures),
            calls=tuple(calls),
        )

    def _signature(
        self,
        function_node: Node,
        definition_id: str,
        content: bytes,
    ) -> PythonFunctionSignature:
        parameters_node = function_node.child_by_field_name("parameters")
        if parameters_node is None:
            raise VerifierContractError(
                "Pinned Python grammar omitted function parameters."
            )
        parameter_nodes = python_non_comment_named_children(parameters_node)
        parameter_count = sum(
            node.type not in {"positional_separator", "keyword_separator"}
            for node in parameter_nodes
        )
        if parameter_count > MAX_PYTHON_PARAMETERS_PER_FUNCTION:
            raise VerifierResourceLimitError(
                "Python function parameter budget exceeded.",
                f"Limit: {MAX_PYTHON_PARAMETERS_PER_FUNCTION}.",
            )
        slash_index = next(
            (
                index
                for index, node in enumerate(parameter_nodes)
                if node.type == "positional_separator"
            ),
            None,
        )
        keyword_only = False
        position = 0
        parameters: list[PythonParameterFact] = []
        reasons: set[str] = set()
        for index, parameter_node in enumerate(parameter_nodes):
            if parameter_node.type == "positional_separator":
                continue
            if parameter_node.type == "keyword_separator":
                keyword_only = True
                continue
            identifiers = parameter_binding_identifiers(parameter_node)
            if len(identifiers) != 1:
                reasons.add("python.destructured_parameter_mapping_unsupported")
                continue
            identifier = identifiers[0]
            name = content[identifier.start_byte : identifier.end_byte].decode("utf-8")
            variadic_kind = self._variadic_kind(parameter_node)
            is_variadic = variadic_kind is not None
            if variadic_kind == "list":
                keyword_only = True
            kind: ParameterKind | None
            if is_variadic:
                kind = None
                reasons.add("python.variadic_parameter_mapping_unsupported")
            elif slash_index is not None and index < slash_index:
                kind = ParameterKind.POSITIONAL_ONLY
            elif keyword_only:
                kind = ParameterKind.KEYWORD_ONLY
            else:
                kind = ParameterKind.POSITIONAL_OR_KEYWORD
            has_default = parameter_node.type in {
                "default_parameter",
                "typed_default_parameter",
            }
            default_node = parameter_node.child_by_field_name("value")
            parameters.append(
                PythonParameterFact(
                    name=name,
                    kind=kind,
                    position=position,
                    span=source_span_from_node(identifier),
                    has_default=has_default,
                    default_is_static_literal=(
                        has_default
                        and default_node is not None
                        and self._default_is_static_literal(default_node)
                    ),
                    is_variadic=is_variadic,
                )
            )
            position += 1
        names = [value.name for value in parameters]
        if len(names) != len(set(names)):
            reasons.add("python.duplicate_parameter_name_unsupported")
        parent = function_node.parent
        decorated = parent is not None and parent.type == "decorated_definition"
        if decorated:
            reasons.add("python.decorated_callee_mapping_unsupported")
        return PythonFunctionSignature(
            definition_id=definition_id,
            decorated=decorated,
            parameters=tuple(parameters),
            unsupported_reasons=tuple(sorted(reasons)),
        )

    def _variadic_kind(self, parameter_node: Node) -> str | None:
        pending = [parameter_node]
        while pending:
            current = pending.pop()
            if current.type == "list_splat_pattern":
                return "list"
            if current.type == "dictionary_splat_pattern":
                return "dictionary"
            pending.extend(reversed(current.named_children))
        return None

    def _default_is_static_literal(self, node: Node) -> bool:
        return node.type in {
            "concatenated_string",
            "ellipsis",
            "false",
            "float",
            "integer",
            "none",
            "string",
            "true",
        }

    def _call_syntax(self, call_node: Node, content: bytes) -> PythonCallSyntax:
        arguments_node = call_node.child_by_field_name("arguments")
        if arguments_node is None:
            raise VerifierContractError("Pinned Python grammar omitted call arguments.")
        argument_nodes = python_non_comment_named_children(arguments_node)
        if len(argument_nodes) > MAX_PYTHON_ARGUMENTS_PER_CALL:
            raise VerifierResourceLimitError(
                "Python call argument budget exceeded.",
                f"Limit: {MAX_PYTHON_ARGUMENTS_PER_CALL}.",
            )
        arguments: list[PythonCallArgumentFact] = []
        reasons: set[str] = set()
        positional_index = 0
        for argument_node in argument_nodes:
            if argument_node.type == "list_splat":
                reasons.add("python.star_argument_mapping_unsupported")
                continue
            if argument_node.type == "dictionary_splat":
                reasons.add("python.double_star_argument_mapping_unsupported")
                continue
            if argument_node.type == "keyword_argument":
                name_node = argument_node.child_by_field_name("name")
                value_node = argument_node.child_by_field_name("value")
                if name_node is None or value_node is None:
                    raise VerifierContractError(
                        "Pinned Python grammar omitted keyword argument fields."
                    )
                arguments.append(
                    PythonCallArgumentFact(
                        kind=CallArgumentKind.KEYWORD,
                        position=None,
                        name=content[name_node.start_byte : name_node.end_byte].decode(
                            "utf-8"
                        ),
                        span=source_span_from_node(value_node),
                    )
                )
                continue
            arguments.append(
                PythonCallArgumentFact(
                    kind=CallArgumentKind.POSITIONAL,
                    position=positional_index,
                    name=None,
                    span=source_span_from_node(argument_node),
                )
            )
            positional_index += 1
        return PythonCallSyntax(
            span=source_span_from_node(call_node),
            arguments=tuple(arguments),
            unsupported_reasons=tuple(sorted(reasons)),
        )

    def _map_call(
        self,
        edge: CallGraphEdge,
        call_syntax: PythonCallSyntax,
        signature: PythonFunctionSignature,
    ) -> tuple[tuple[CallArgumentBinding, ...], tuple[str, ...]]:
        fatal_reasons = set(call_syntax.unsupported_reasons)
        fatal_reasons.update(signature.unsupported_reasons)
        if fatal_reasons:
            return (), tuple(sorted(fatal_reasons))
        positional_parameters = tuple(
            value
            for value in signature.parameters
            if value.kind
            in {
                ParameterKind.POSITIONAL_ONLY,
                ParameterKind.POSITIONAL_OR_KEYWORD,
            }
        )
        parameter_by_name = {value.name: value for value in signature.parameters}
        pairs: list[tuple[PythonCallArgumentFact, PythonParameterFact]] = []
        mapped_parameter_positions: set[int] = set()
        positional_arguments = tuple(
            value
            for value in call_syntax.arguments
            if value.kind is CallArgumentKind.POSITIONAL
        )
        if len(positional_arguments) > len(positional_parameters):
            fatal_reasons.add("python.argument_count_mismatch")
        else:
            for argument, parameter in zip(
                positional_arguments,
                positional_parameters,
                strict=False,
            ):
                pairs.append((argument, parameter))
                mapped_parameter_positions.add(parameter.position)
        for argument in call_syntax.arguments:
            if argument.kind is not CallArgumentKind.KEYWORD:
                continue
            if argument.name is None:
                raise VerifierContractError(
                    "Copied Python keyword argument omitted its name."
                )
            parameter = parameter_by_name.get(argument.name)
            if parameter is None:
                fatal_reasons.add("python.unexpected_keyword_argument")
            elif parameter.kind is ParameterKind.POSITIONAL_ONLY:
                fatal_reasons.add("python.positional_only_parameter_as_keyword")
            elif parameter.position in mapped_parameter_positions:
                fatal_reasons.add("python.duplicate_argument_for_parameter")
            else:
                pairs.append((argument, parameter))
                mapped_parameter_positions.add(parameter.position)
        if fatal_reasons:
            return (), tuple(sorted(fatal_reasons))
        nonfatal_reasons: set[str] = set()
        for parameter in signature.parameters:
            if (
                parameter.is_variadic
                or parameter.position in mapped_parameter_positions
            ):
                continue
            if not parameter.has_default:
                fatal_reasons.add("python.missing_required_argument")
            elif not parameter.default_is_static_literal:
                nonfatal_reasons.add("python.dynamic_default_semantics_unsupported")
        if fatal_reasons:
            return (), tuple(sorted(fatal_reasons | nonfatal_reasons))
        return (
            tuple(
                self._binding(edge, argument, parameter)
                for argument, parameter in pairs
            ),
            tuple(sorted(nonfatal_reasons)),
        )

    def _binding(
        self,
        edge: CallGraphEdge,
        argument: PythonCallArgumentFact,
        parameter: PythonParameterFact,
    ) -> CallArgumentBinding:
        if edge.callee is None or parameter.kind is None:
            raise VerifierContractError(
                "Python mapper attempted to emit an unresolved binding."
            )
        caller_sha256 = self._source_sha256_by_module_id[edge.caller_module_id]
        callee_sha256 = self._source_sha256_by_module_id[edge.callee.module_id]
        edge_id = call_edge_id(edge, self._source_sha256_by_module_id)
        value_id = argument_value_id(
            edge.caller_module_id,
            caller_sha256,
            argument.span,
        )
        target_parameter_id = parameter_id(
            edge.callee.module_id,
            edge.callee.definition_id,
            callee_sha256,
            parameter.name,
            parameter.kind,
            parameter.position,
            parameter.span,
        )
        binding = CallArgumentBinding(
            binding_id="",
            call_edge_id=edge_id,
            call_site_id=call_site_id(edge, caller_sha256),
            caller_module_id=edge.caller_module_id,
            caller_definition_id=edge.caller_definition_id,
            callee_module_id=edge.callee.module_id,
            callee_definition_id=edge.callee.definition_id,
            caller_source_sha256=caller_sha256,
            callee_source_sha256=callee_sha256,
            call_span=edge.call.span,
            argument_kind=argument.kind,
            argument_position=argument.position,
            argument_name=argument.name,
            argument_span=argument.span,
            argument_value_id=value_id,
            parameter_id=target_parameter_id,
            parameter_name=parameter.name,
            parameter_kind=parameter.kind,
            parameter_position=parameter.position,
            parameter_span=parameter.span,
        )
        return replace(
            binding,
            binding_id=call_argument_binding_id(binding),
        )

    def _uncertainty(
        self,
        edge: CallGraphEdge,
        reason: str,
    ) -> InterproceduralUncertainty:
        if edge.callee is None:
            raise VerifierContractError(
                "Python mapper attempted uncertainty for an unresolved edge."
            )
        caller_sha256 = self._source_sha256_by_module_id[edge.caller_module_id]
        return InterproceduralUncertainty(
            call_edge_id=call_edge_id(edge, self._source_sha256_by_module_id),
            call_site_id=call_site_id(edge, caller_sha256),
            caller_module_id=edge.caller_module_id,
            caller_definition_id=edge.caller_definition_id,
            callee_module_id=edge.callee.module_id,
            callee_definition_id=edge.callee.definition_id,
            caller_source_sha256=caller_sha256,
            callee_source_sha256=self._source_sha256_by_module_id[
                edge.callee.module_id
            ],
            call_span=edge.call.span,
            reason=reason,
        )
