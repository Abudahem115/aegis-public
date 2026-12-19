"""Select dangerous code arguments without borrowing shell/process semantics."""

from ....exceptions import VerifierContractError
from ....parsers import CallGraph, SourceSpan
from ...interprocedural import InterproceduralModuleInput
from ...interprocedural_multihop import MultiHopFlow
from ...project_code_execution.code_execution_chain_has_project_ownership import (
    code_execution_chain_has_project_ownership,
)
from ...project_code_execution.code_execution_evidence_status import (
    CodeExecutionEvidenceStatus,
)
from ...project_code_execution.code_execution_flow_assessment import (
    CodeExecutionFlowAssessment,
)
from .python_tracking_builtin_call_is_trusted import (
    python_tracking_builtin_call_is_trusted,
)


def assess_python_code_execution_flow(
    trace: MultiHopFlow,
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
    argument_spans: tuple[SourceSpan, ...] | None,
) -> CodeExecutionFlowAssessment:
    """Retain uncertainty independently from lexical identity qualification."""

    source = next(
        item for item in inputs if item.module.module_id == trace.source_module_id
    )
    sink = next(
        item for item in inputs if item.module.module_id == trace.sink_module_id
    )
    reasons: set[str] = set()
    argument_span: SourceSpan | None = None
    if argument_spans is None:
        reasons.add("non_positional_code_operand_mapping_not_proven")
    elif not 0 <= trace.sink_argument_index < len(argument_spans):
        raise VerifierContractError(
            "Code evidence argument index escapes its exact call."
        )
    else:
        argument_span = argument_spans[trace.sink_argument_index]
    # The exec call itself creates a namespace barrier. Ignore only its own
    # target when proving this exact candidate prefix, never other exec calls.
    ignored = frozenset(
        call.target_span
        for call in sink.module.parsed_module.calls
        if call.span == trace.sink_span and call.target_path == trace.sink_target_path
    )
    source_ignored: frozenset[SourceSpan] = (
        ignored if source.module.module_id == sink.module.module_id else frozenset()
    )
    if not python_tracking_builtin_call_is_trusted(
        source.module,
        trace.source_definition_id,
        trace.source_span,
        trace.source_target_path,
        source_ignored,
    ):
        reasons.add("builtin_input_source_identity_not_proven")
    if not python_tracking_builtin_call_is_trusted(
        sink.module,
        trace.sink_definition_id,
        trace.sink_span,
        trace.sink_target_path,
        ignored,
    ):
        reasons.add("builtin_eval_exec_sink_identity_not_proven")
    if not code_execution_chain_has_project_ownership(trace, graph):
        reasons.add("resolved_call_chain_ownership_not_proven")
    if reasons:
        status = CodeExecutionEvidenceStatus.UNKNOWN
    elif trace.sink_argument_index != 0:
        status = CodeExecutionEvidenceStatus.NOT_CODE_ARGUMENT
        reasons.add("tainted_operand_is_not_executable_code_argument_zero")
    else:
        status = CodeExecutionEvidenceStatus.IDENTITY_BOUND
    return CodeExecutionFlowAssessment(
        trace,
        source.snapshot.sha256,
        sink.snapshot.sha256,
        argument_span,
        status,
        tuple(sorted(reasons)),
    )
