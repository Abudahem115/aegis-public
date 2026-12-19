"""Retain exact invocation facts without treating callee-local taint as caller taint."""

from dataclasses import replace

from ....parsers import CallGraph
from ...interprocedural import InterproceduralModuleInput
from ...interprocedural_multihop import MultiHopFlow
from ...process_execution import ProcessControlKind, ProcessInvocationEvaluation
from ...project_code_execution.code_execution_chain_has_project_ownership import (
    code_execution_chain_has_project_ownership,
)
from ...project_process_execution import (
    ProcessFlowAssessment,
    ProcessFlowStatus,
    process_flow_assessment_id,
)
from .locate_python_project_process_operand import locate_python_project_process_operand
from .python_subprocess_target_is_trusted import python_subprocess_target_is_trusted
from .python_tracking_builtin_call_is_trusted import (
    python_tracking_builtin_call_is_trusted,
)


def assess_python_project_process_flow(
    trace: MultiHopFlow,
    source: InterproceduralModuleInput,
    sink: InterproceduralModuleInput,
    graph: CallGraph,
    invocation: ProcessInvocationEvaluation | None,
) -> ProcessFlowAssessment:
    """Only same-module, uniquely matching local evidence can bind a role here.

    Across files, source spans live in different namespaces. Equal byte offsets
    cannot correlate a caller source to unrelated local evidence in the callee.
    Seeded type/role transport needs its own replay and remains explicit UNKNOWN.
    """

    reasons: set[str] = set()
    if not python_tracking_builtin_call_is_trusted(
        source.module,
        trace.source_definition_id,
        trace.source_span,
        trace.source_target_path,
    ):
        reasons.add("builtin_input_source_identity_not_proven")
    if not python_subprocess_target_is_trusted(sink.module, trace.sink_definition_id):
        reasons.add("canonical_subprocess_identity_not_proven")
    if not code_execution_chain_has_project_ownership(trace, graph):
        reasons.add("resolved_call_chain_ownership_not_proven")
    role = ProcessControlKind.UNKNOWN
    operand = None
    index = None
    if invocation is None:
        reasons.add("terminal_process_invocation_not_matched")
    else:
        if trace.source_module_id != trace.sink_module_id:
            reasons.add("cross_file_process_role_requires_seeded_source_replay")
        matches = tuple(
            item
            for item in invocation.evidence
            if item.source_target_path == trace.source_target_path
            and item.source_span == trace.source_span
            and item.sink_argument_index == trace.sink_argument_index
        )
        if len(matches) != 1:
            reasons.add("terminal_process_role_not_uniquely_correlated")
        elif matches[0].control_kind is ProcessControlKind.UNKNOWN:
            reasons.add("terminal_process_context_unknown")
        if not reasons:
            index = matches[0].argv_index
            operand = locate_python_project_process_operand(sink.snapshot, trace, index)
            if operand is None:
                reasons.add("terminal_process_operand_not_uniquely_located")
                index = None
            else:
                role = matches[0].control_kind
    if invocation is not None:
        reasons.update(invocation.reason_codes)
    status = (
        ProcessFlowStatus.UNKNOWN
        if role is ProcessControlKind.UNKNOWN
        else ProcessFlowStatus.CONTEXT_BOUND
    )
    result = ProcessFlowAssessment(
        "",
        trace,
        source.snapshot.sha256,
        sink.snapshot.sha256,
        invocation,
        operand,
        index,
        role,
        status,
        tuple(sorted(reasons)),
    )
    return replace(result, assessment_id=process_flow_assessment_id(result))
