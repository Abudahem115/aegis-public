"""Bind requested terminal flows to freshly reconstructed process invocations."""

from dataclasses import replace

from ....exceptions import VerifierContractError, VerifierResourceLimitError
from ....parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    link_project_modules,
)
from ....parsers.languages.python import PythonLanguagePlugin
from ....validation import FileSnapshot
from ...interprocedural import InterproceduralModuleInput
from ...interprocedural_multihop_process_evidence.join_multi_hop_process_evidence import (
    join_multi_hop_process_evidence,
)
from ...interprocedural_rules.python_interprocedural_cwe78_shell_rule import (
    python_interprocedural_cwe78_shell_rule,
)
from ...process_execution import (
    ProcessExecutionContext,
    validate_process_execution_context,
)
from ...project_process_execution import (
    ProjectProcessExecutionEvidence,
    process_flow_assessment_order_key,
    project_process_execution_evidence_id,
    validate_project_process_execution_evidence,
)
from ...project_process_execution.constants import (
    MAX_PROJECT_PROCESS_ASSESSMENTS,
    PROJECT_PROCESS_EXECUTION_LIMITATIONS,
    PROJECT_PROCESS_EXECUTION_SCHEMA,
)
from ...project_process_execution.project_process_contract_shape_matches import (
    project_process_contract_shape_matches,
)
from ...project_process_execution.project_process_execution_completeness import (
    project_process_execution_completeness,
)
from ...project_process_execution.terminal_process_tracking_projection import (
    terminal_process_tracking_projection,
)
from ...project_tracking import ProjectTaintTrackingResult
from ...taint import TaintPolicy
from .assess_python_project_process_flow import assess_python_project_process_flow
from .build_python_process_operand_contexts import build_python_process_operand_contexts
from .track_python_project_taint import track_python_project_taint


def build_python_project_process_execution_evidence(
    modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
    tracking: ProjectTaintTrackingResult,
    requested_policies: tuple[TaintPolicy, ...],
    context: ProcessExecutionContext,
) -> ProjectProcessExecutionEvidence:
    """Source-only neutral evidence; no solver, Finding, or coverage upgrade."""

    validate_process_execution_context(context)
    policy = python_interprocedural_cwe78_shell_rule().taint_policy
    if type(requested_policies) is not tuple or policy not in requested_policies:
        raise VerifierContractError(
            "Process bridge requires its exact pinned input policy."
        )
    replayed = track_python_project_taint(modules, requested_policies)
    if (
        not project_process_contract_shape_matches(tracking, replayed)
        or tracking != replayed
    ):
        raise VerifierContractError(
            "Process tracking evidence disagrees with source replay."
        )
    selected = next(item for item in replayed.policies if item.policy == policy)
    if len(selected.terminal_flows) > MAX_PROJECT_PROCESS_ASSESSMENTS:
        raise VerifierResourceLimitError(
            "Project process assessment inventory budget exceeded."
        )
    inputs = {
        module.module_id: InterproceduralModuleInput(snapshot, module)
        for snapshot, module in modules
    }
    graph = link_project_modules(
        tuple(inputs[key].module for key in sorted(inputs)),
        LanguageId.PYTHON,
        create_language_registry((PythonLanguagePlugin(),)),
    )
    sink_ids = {flow.sink_module_id for flow in selected.terminal_flows}
    process = tuple(
        build_python_process_operand_contexts(
            inputs[key].snapshot, inputs[key].module, context
        ).process_execution
        for key in sorted(sink_ids)
    )
    projection = terminal_process_tracking_projection(selected)
    joined = join_multi_hop_process_evidence(projection, process)
    matched = {
        item.multi_hop_flow.flow_id: item.process_invocation for item in joined.evidence
    }
    assessments = tuple(
        sorted(
            (
                assess_python_project_process_flow(
                    trace,
                    inputs[trace.source_module_id],
                    inputs[trace.sink_module_id],
                    graph,
                    matched.get(trace.flow_id),
                )
                for trace in selected.terminal_flows
            ),
            key=process_flow_assessment_order_key,
        )
    )
    result = ProjectProcessExecutionEvidence(
        PROJECT_PROCESS_EXECUTION_SCHEMA,
        "",
        replayed,
        context,
        policy,
        assessments,
        process,
        project_process_execution_completeness(selected, assessments, process),
        PROJECT_PROCESS_EXECUTION_LIMITATIONS,
    )
    result = replace(result, result_id=project_process_execution_evidence_id(result))
    validate_project_process_execution_evidence(result, replayed, context, policy)
    return result
