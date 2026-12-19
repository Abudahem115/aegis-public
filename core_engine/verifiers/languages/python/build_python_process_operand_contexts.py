"""Source-owned M12 replay joined to separately proven local operand types."""

from dataclasses import replace

from ....exceptions import VerifierContractError
from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...analyze_module_process_execution import analyze_module_process_execution
from ...analyze_module_taint import analyze_module_taint
from ...build_module_cfg import build_module_cfg
from ...build_module_data_flow import build_module_data_flow
from ...process_execution import (
    ProcessArgumentsShape,
    ProcessExecutionContext,
    ProcessShellMode,
    validate_process_execution_context,
)
from ...process_operand_types import ProcessOperandType
from ...process_operand_types.module_process_operand_contexts import (
    ModuleProcessOperandContexts,
)
from ...process_operand_types.module_process_operand_contexts_id import (
    module_process_operand_contexts_id,
)
from ...process_operand_types.process_operand_context_evidence import (
    ProcessOperandContextEvidence,
)
from .build_python_process_operand_types import build_python_process_operand_types
from .python_cfg_builder_plugin import PythonCFGBuilderPlugin
from .python_data_flow_builder_plugin import PythonDataFlowBuilderPlugin
from .python_process_execution_analyzer_plugin import (
    PythonProcessExecutionAnalyzerPlugin,
)
from .python_subprocess_input_policy import python_subprocess_input_policy
from .python_taint_analyzer_plugin import PythonTaintAnalyzerPlugin


def build_python_process_operand_contexts(
    snapshot: FileSnapshot, module: ProjectModule, context: ProcessExecutionContext
) -> ModuleProcessOperandContexts:
    """Refine only shape; retain original M12 decisions and every uncertainty."""
    validate_process_execution_context(context)
    types = build_python_process_operand_types(snapshot, module)
    cfg = build_module_cfg(
        snapshot, module, LanguageId.PYTHON, PythonCFGBuilderPlugin()
    )
    data_flow = build_module_data_flow(
        snapshot, module, cfg, LanguageId.PYTHON, PythonDataFlowBuilderPlugin()
    )
    policy = python_subprocess_input_policy()
    taint = analyze_module_taint(
        snapshot,
        module,
        cfg,
        data_flow,
        LanguageId.PYTHON,
        policy,
        PythonTaintAnalyzerPlugin(),
    )
    process = analyze_module_process_execution(
        snapshot,
        module,
        cfg,
        data_flow,
        taint,
        policy,
        context,
        LanguageId.PYTHON,
        PythonProcessExecutionAnalyzerPlugin(),
    )
    invocations = {
        (item.function_definition_id, item.span, item.target_path): item
        for item in process.invocations
    }
    if len(invocations) != len(process.invocations):
        raise VerifierContractError(
            "Source replay contains duplicate process invocation identities."
        )
    consumed: set[str] = set()
    records: list[ProcessOperandContextEvidence] = []
    for operand in types.records:
        invocation = (
            None
            if operand.function_definition_id is None
            else invocations.get(
                (operand.function_definition_id, operand.call_span, operand.target_path)
            )
        )
        reasons = set(operand.reasons)
        shape = ProcessArgumentsShape.UNKNOWN
        shell = ProcessShellMode.UNKNOWN
        applied = False
        if invocation is None:
            reasons.add("matching_process_invocation_not_modeled")
        else:
            consumed.add(invocation.evaluation_id)
            reasons.update(invocation.reason_codes)
            shape, shell = invocation.arguments_shape, invocation.shell_mode
            if operand.operand_type is ProcessOperandType.TEXT:
                if shape not in {
                    ProcessArgumentsShape.UNKNOWN,
                    ProcessArgumentsShape.TEXT,
                }:
                    raise VerifierContractError(
                        "Source type proof contradicts the original process argument shape."
                    )
                applied = shape is ProcessArgumentsShape.UNKNOWN
                shape = ProcessArgumentsShape.TEXT
            elif shape is ProcessArgumentsShape.TEXT:
                shape = ProcessArgumentsShape.UNKNOWN
                reasons.add("original_text_shape_not_source_proven")
        records.append(
            ProcessOperandContextEvidence(
                operand,
                None if invocation is None else invocation.evaluation_id,
                shape,
                shell,
                applied,
                tuple(sorted(reasons)),
            )
        )
    if consumed != {item.evaluation_id for item in process.invocations}:
        raise VerifierContractError(
            "Original process invocation is absent from the source type inventory."
        )
    result = ModuleProcessOperandContexts(
        "aegis.process-operand-contexts/0.1.0",
        "",
        context,
        types,
        process,
        tuple(records),
        (
            "only_argument_shape_is_refined_original_m12_results_are_retained",
            "shell_mode_is_original_static_option_not_proof_of_effective_interpreter",
            "all_original_invocation_and_module_uncertainties_remain_applicable",
            "text_shell_disabled_is_not_safe_argument_or_executable_selection",
            "no_new_reachability_taint_violation_coverage_or_patch_acceptance_claim",
        ),
    )
    return replace(result, result_id=module_process_operand_contexts_id(result))
