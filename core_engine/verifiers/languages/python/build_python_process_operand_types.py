"""Reconstruct source-owned local operand type evidence without changing M12."""

from dataclasses import replace
from operator import attrgetter

from ....exceptions import VerifierContractError, VerifierResourceLimitError
from ....parsers import CallExecutionKind, LanguageId, ProjectModule
from ....parsers.file_snapshot_contract_error import file_snapshot_contract_error
from ....parsers.languages.python import PythonLanguagePlugin
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ....validation import FileSnapshot
from ...build_module_cfg import build_module_cfg
from ...build_module_data_flow import build_module_data_flow
from ...process_operand_types import (
    ModuleProcessOperandTypes,
    ProcessOperandType,
    ProcessOperandTypeEvidence,
)
from ...process_operand_types.constants import (
    MAX_OPERAND_TYPE_CALLS,
    MAX_OPERAND_TYPE_MODULE_BYTES,
    PROCESS_OPERAND_TYPES_ASSUMPTIONS,
    PROCESS_OPERAND_TYPES_LIMITATIONS,
    PROCESS_OPERAND_TYPES_PROFILE,
    PROCESS_OPERAND_TYPES_SCHEMA,
)
from ...process_operand_types.module_process_operand_types_id import (
    module_process_operand_types_id,
)
from ...project_code_control.code_control_contract_shape_matches import (
    code_control_contract_shape_matches,
)
from .python_cfg_builder_plugin import PythonCFGBuilderPlugin
from .python_data_flow_builder_plugin import PythonDataFlowBuilderPlugin
from .python_function_nodes import python_function_nodes
from .python_non_comment_named_children import python_non_comment_named_children
from .python_process_operand_type_analyzer import PythonProcessOperandTypeAnalyzer
from .python_subprocess_target_is_trusted import python_subprocess_target_is_trusted


def build_python_process_operand_types(
    snapshot: FileSnapshot, module: ProjectModule
) -> ModuleProcessOperandTypes:
    error = file_snapshot_contract_error(snapshot)
    if error is not None or not isinstance(module, ProjectModule):
        raise VerifierContractError(
            "Process operand types require immutable source/module inputs."
        )
    if snapshot.size_bytes > MAX_OPERAND_TYPE_MODULE_BYTES:
        raise VerifierResourceLimitError("Process operand type module budget exceeded.")
    fresh = PythonLanguagePlugin().parse(snapshot)
    if (
        not code_control_contract_shape_matches(module.parsed_module, fresh)
        or module.parsed_module != fresh
    ):
        raise VerifierContractError(
            "Process operand parser facts disagree with source replay."
        )
    cfg = build_module_cfg(
        snapshot, module, LanguageId.PYTHON, PythonCFGBuilderPlugin()
    )
    data_flow = build_module_data_flow(
        snapshot, module, cfg, LanguageId.PYTHON, PythonDataFlowBuilderPlugin()
    )
    targets = frozenset(
        ("subprocess", name)
        for name in ("run", "Popen", "call", "check_call", "check_output")
    )
    selected = tuple(
        call
        for call in fresh.calls
        if call.execution_kind is CallExecutionKind.RUNTIME
        and call.target_path in targets
    )
    if len(selected) > MAX_OPERAND_TYPE_CALLS:
        raise VerifierResourceLimitError(
            "Process operand type call inventory budget exceeded."
        )
    tree = parse_valid_python_tree(
        snapshot.content, snapshot.path, load_python_language()
    )
    functions = {
        source_span_from_node(node): node
        for node in python_function_nodes(tree.root_node)
    }
    definitions = {item.definition_id: item for item in fresh.definitions}
    flows = {item.definition_id: item for item in data_flow.functions}
    records: list[ProcessOperandTypeEvidence] = []
    for call in selected:
        definition_id = call.scope.definition_id
        definition = definitions.get(definition_id or "")
        flow = flows.get(definition_id or "")
        function = None if definition is None else functions.get(definition.span)
        reasons: set[str] = set()
        operand_span = None
        proof_type = ProcessOperandType.UNKNOWN
        definition_ids: tuple[str, ...] = ()
        dependency_spans = ()
        if definition_id is None or function is None or flow is None:
            reasons.add("non_function_operand_type_not_modeled")
        elif not python_subprocess_target_is_trusted(module, definition_id):
            reasons.add("canonical_subprocess_identity_not_proven")
        else:
            analyzer = PythonProcessOperandTypeAnalyzer(
                snapshot.content, module, function, flow
            )
            syntax = analyzer.nodes.get(call.span)
            arguments = (
                None
                if syntax is None or syntax.type != "call"
                else syntax.child_by_field_name("arguments")
            )
            values = (
                ()
                if arguments is None
                else python_non_comment_named_children(arguments)
            )
            positional = tuple(
                value for value in values if value.type != "keyword_argument"
            )
            keyword_operands = tuple(
                value.child_by_field_name("value")
                for value in values
                if value.type == "keyword_argument"
                and (name := value.child_by_field_name("name")) is not None
                and snapshot.content[name.start_byte : name.end_byte] == b"args"
            )
            operands = positional[:1] + keyword_operands
            if (
                arguments is None
                or len(operands) != 1
                or operands[0] is None
                or any(
                    value.type in {"list_splat", "dictionary_splat"} for value in values
                )
            ):
                reasons.add("process_operand_position_not_proven")
            else:
                operand = operands[0]
                operand_span = source_span_from_node(operand)
                if analyzer.prove(operand):
                    proof_type = ProcessOperandType.TEXT
                reasons.update(analyzer.reasons)
                definition_ids = tuple(sorted(analyzer.definition_ids))
                dependency_spans = tuple(
                    sorted(analyzer.spans, key=attrgetter("start_byte", "end_byte"))
                )
        records.append(
            ProcessOperandTypeEvidence(
                definition_id,
                call.target_path or (),
                call.span,
                operand_span,
                proof_type,
                definition_ids,
                dependency_spans,
                tuple(sorted(reasons)),
            )
        )
    result = ModuleProcessOperandTypes(
        PROCESS_OPERAND_TYPES_SCHEMA,
        PROCESS_OPERAND_TYPES_PROFILE,
        "",
        module.module_id,
        snapshot.sha256,
        (
            fresh.parser_name,
            fresh.parser_version,
            fresh.grammar_name,
            fresh.grammar_version,
            fresh.grammar_abi_version,
            fresh.ir_schema_version,
        ),
        tuple(records),
        PROCESS_OPERAND_TYPES_ASSUMPTIONS,
        PROCESS_OPERAND_TYPES_LIMITATIONS,
    )
    return replace(result, result_id=module_process_operand_types_id(result))
