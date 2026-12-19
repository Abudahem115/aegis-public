"""Orchestrator joining interprocedural taint flows with process execution."""

from dataclasses import replace

from ..exceptions import VerifierContractError, VerifierResourceLimitError
from ..parsers import CallGraph, LanguageId
from .interprocedural_process_join import (
    INTERPROCEDURAL_PROCESS_JOIN_LIMITATIONS,
    INTERPROCEDURAL_PROCESS_JOIN_SCHEMA_VERSION,
    MAX_INTERPROCEDURAL_PROCESS_EVIDENCE,
    MAX_INTERPROCEDURAL_PROCESS_MATCHES,
    MAX_INTERPROCEDURAL_PROCESS_UNCERTAINTIES,
    InterproceduralProcessEvidence,
    InterproceduralProcessJoinCompleteness,
    InterproceduralProcessJoinUncertainty,
    InterproceduralProcessMatch,
    ProjectInterproceduralProcessJoinResult,
    derive_interprocedural_process_control_kind,
    interprocedural_process_evidence_id,
    interprocedural_process_evidence_order_key,
    interprocedural_process_join_uncertainty_order_key,
    interprocedural_process_match_id,
    interprocedural_process_match_order_key,
    project_interprocedural_process_join_result_id,
    validate_interprocedural_process_join_inputs,
    validate_project_interprocedural_process_join_result,
)
from .interprocedural_taint import (
    InterproceduralTaintCompleteness,
    ProjectInterproceduralTaint,
)
from .process_execution import (
    ModuleProcessExecution,
    ProcessControlKind,
    ProcessExecutionCompleteness,
    ProcessExecutionContext,
    ProcessInvocationEvaluation,
    process_execution_context_sha256,
)
from .taint import TaintPolicy, taint_policy_sha256


def join_interprocedural_process(
    interprocedural_taint: ProjectInterproceduralTaint,
    process_executions: tuple[ModuleProcessExecution, ...],
    graph: CallGraph,
    policy: TaintPolicy,
    context: ProcessExecutionContext,
    language_id: LanguageId,
) -> ProjectInterproceduralProcessJoinResult:
    """Join interprocedural taint flows with process execution classifications."""

    validate_interprocedural_process_join_inputs(
        interprocedural_taint,
        process_executions,
        graph,
        policy,
        context,
        language_id,
    )
    seeds_by_id = {seed.seed_id: seed for seed in interprocedural_taint.seeds}
    pe_by_module: dict[str, ModuleProcessExecution] = {}
    invocations_by_key: dict[
        tuple[str, str, tuple[str, ...], int, int],
        list[ProcessInvocationEvaluation],
    ] = {}
    for pe in process_executions:
        pe_by_module[pe.module_id] = pe
        for inv in pe.invocations:
            key = (
                pe.module_id,
                pe.source_sha256,
                inv.target_path,
                inv.span.start_byte,
                inv.span.end_byte,
            )
            invocations_by_key.setdefault(key, []).append(inv)
    matches: list[InterproceduralProcessMatch] = []
    evidence_list: list[InterproceduralProcessEvidence] = []
    uncertainties: list[InterproceduralProcessJoinUncertainty] = []
    for u in interprocedural_taint.uncertainties:
        # u.binding_id is always non-empty, unlike u.seed_id (None whenever
        # the binding never reached a seed); falling back to "" would let
        # two distinct uncertain bindings collapse into one record below
        # (matches[]/evidence_list[] aside, uncertainties are deduplicated
        # by full field equality), silently losing one of them.
        uncertainties.append(
            InterproceduralProcessJoinUncertainty(
                interprocedural_flow_id=(
                    u.seed_id if u.seed_id is not None else u.binding_id
                ),
                callee_module_id=u.callee_module_id,
                reason=u.reason,
            )
        )
    for flow in interprocedural_taint.flows:
        seed = seeds_by_id.get(flow.seed_id)
        if seed is None:
            raise VerifierContractError(
                f"Flow references unknown seed: {flow.seed_id!r}."
            )
        pe = pe_by_module.get(flow.callee_module_id)
        if pe is None:
            uncertainties.append(
                InterproceduralProcessJoinUncertainty(
                    interprocedural_flow_id=flow.flow_id,
                    callee_module_id=flow.callee_module_id,
                    reason="PROCESS_EXECUTION_MODULE_NOT_FOUND",
                )
            )
            continue
        inv_key = (
            flow.callee_module_id,
            flow.callee_source_sha256,
            flow.sink_target_path,
            flow.sink_span.start_byte,
            flow.sink_span.end_byte,
        )
        candidate_invs = invocations_by_key.get(inv_key, [])
        if not candidate_invs:
            uncertainties.append(
                InterproceduralProcessJoinUncertainty(
                    interprocedural_flow_id=flow.flow_id,
                    callee_module_id=flow.callee_module_id,
                    reason="PROCESS_INVOCATION_NOT_MATCHED",
                )
            )
            continue
        if len(candidate_invs) > 1:
            eval_ids = {inv.evaluation_id for inv in candidate_invs}
            if len(eval_ids) < len(candidate_invs):
                raise VerifierContractError(
                    "Duplicate process invocation evaluation ID in same module span."
                )
            uncertainties.append(
                InterproceduralProcessJoinUncertainty(
                    interprocedural_flow_id=flow.flow_id,
                    callee_module_id=flow.callee_module_id,
                    reason="AMBIGUOUS_PROCESS_INVOCATION_MATCH",
                )
            )
            continue
        inv = candidate_invs[0]
        control_kind = derive_interprocedural_process_control_kind(
            inv, flow.sink_argument_index, context
        )
        element_completeness = (
            InterproceduralProcessJoinCompleteness.PARTIAL
            if inv.completeness is ProcessExecutionCompleteness.PARTIAL
            or control_kind is ProcessControlKind.UNKNOWN
            or pe.completeness is ProcessExecutionCompleteness.PARTIAL
            or interprocedural_taint.completeness
            is InterproceduralTaintCompleteness.PARTIAL
            else InterproceduralProcessJoinCompleteness.COMPLETE
        )
        match = InterproceduralProcessMatch(
            match_id="",
            interprocedural_flow_id=flow.flow_id,
            process_invocation_evaluation_id=inv.evaluation_id,
            callee_module_id=flow.callee_module_id,
            callee_source_sha256=flow.callee_source_sha256,
            sink_target_path=flow.sink_target_path,
            sink_span=flow.sink_span,
            sink_argument_index=flow.sink_argument_index,
            control_kind=control_kind,
            shell_mode=inv.shell_mode,
            arguments_shape=inv.arguments_shape,
            executable_source=inv.executable_source,
            executable_resolution=inv.executable_resolution,
            completeness=element_completeness,
        )
        match = replace(match, match_id=interprocedural_process_match_id(match))
        matches.append(match)
        if len(matches) > MAX_INTERPROCEDURAL_PROCESS_MATCHES:
            raise VerifierResourceLimitError(
                "Process join match budget exceeded.",
                f"Limit: {MAX_INTERPROCEDURAL_PROCESS_MATCHES}.",
            )
        evidence = InterproceduralProcessEvidence(
            evidence_id="",
            upstream_taint_flow_id=seed.upstream_taint_flow_id,
            interprocedural_taint_flow_id=flow.flow_id,
            interprocedural_taint_seed_id=seed.seed_id,
            process_match_id=match.match_id,
            process_invocation_evaluation_id=inv.evaluation_id,
            caller_module_id=seed.caller_module_id,
            caller_source_sha256=seed.caller_source_sha256,
            caller_definition_id=seed.caller_definition_id,
            source_target_path=seed.source_target_path,
            source_span=seed.source_span,
            call_edge_id=seed.call_edge_id,
            call_site_id=seed.call_site_id,
            binding_id=seed.binding_id,
            parameter_id=seed.parameter_id,
            parameter_name=seed.parameter_name,
            parameter_span=seed.parameter_span,
            parameter_definition_id=seed.parameter_definition_id,
            callee_module_id=flow.callee_module_id,
            callee_source_sha256=flow.callee_source_sha256,
            callee_definition_id=flow.callee_definition_id,
            callee_definition_chain=flow.callee_definition_chain,
            sink_target_path=flow.sink_target_path,
            sink_span=flow.sink_span,
            sink_argument_index=flow.sink_argument_index,
            control_kind=control_kind,
            shell_mode=inv.shell_mode,
            arguments_shape=inv.arguments_shape,
            executable_source=inv.executable_source,
            executable_resolution=inv.executable_resolution,
            platform_profile=context.platform_profile,
            context_id=context.context_id,
            context_version=context.context_version,
            context_sha256=process_execution_context_sha256(context),
            completeness=element_completeness,
        )
        evidence = replace(
            evidence, evidence_id=interprocedural_process_evidence_id(evidence)
        )
        evidence_list.append(evidence)
        if len(evidence_list) > MAX_INTERPROCEDURAL_PROCESS_EVIDENCE:
            raise VerifierResourceLimitError(
                "Process join evidence budget exceeded.",
                f"Limit: {MAX_INTERPROCEDURAL_PROCESS_EVIDENCE}.",
            )
    ordered_matches = tuple(
        sorted(matches, key=interprocedural_process_match_order_key)
    )
    ordered_evidence = tuple(
        sorted(evidence_list, key=interprocedural_process_evidence_order_key)
    )
    ordered_uncertainties = tuple(
        sorted(
            set(uncertainties),
            key=interprocedural_process_join_uncertainty_order_key,
        )
    )
    if len(ordered_uncertainties) > MAX_INTERPROCEDURAL_PROCESS_UNCERTAINTIES:
        raise VerifierResourceLimitError(
            "Process join uncertainty budget exceeded.",
            f"Limit: {MAX_INTERPROCEDURAL_PROCESS_UNCERTAINTIES}.",
        )
    is_partial = (
        bool(ordered_uncertainties)
        or any(
            m.completeness is InterproceduralProcessJoinCompleteness.PARTIAL
            for m in ordered_matches
        )
        or any(
            e.completeness is InterproceduralProcessJoinCompleteness.PARTIAL
            for e in ordered_evidence
        )
        or interprocedural_taint.completeness
        is InterproceduralTaintCompleteness.PARTIAL
        or any(
            pe.completeness is ProcessExecutionCompleteness.PARTIAL
            for pe in process_executions
        )
    )
    result = ProjectInterproceduralProcessJoinResult(
        join_schema_version=INTERPROCEDURAL_PROCESS_JOIN_SCHEMA_VERSION,
        result_id="",
        language_id=language_id,
        interprocedural_taint_result_id=interprocedural_taint.result_id,
        call_graph_sha256=interprocedural_taint.call_graph_sha256,
        policy_id=policy.policy_id,
        policy_version=policy.policy_version,
        policy_sha256=taint_policy_sha256(policy),
        context_id=context.context_id,
        context_version=context.context_version,
        context_sha256=process_execution_context_sha256(context),
        platform_profile=context.platform_profile,
        completeness=(
            InterproceduralProcessJoinCompleteness.PARTIAL
            if is_partial
            else InterproceduralProcessJoinCompleteness.COMPLETE
        ),
        limitations=INTERPROCEDURAL_PROCESS_JOIN_LIMITATIONS,
        matches=ordered_matches,
        evidence=ordered_evidence,
        uncertainties=ordered_uncertainties,
    )
    result = replace(
        result, result_id=project_interprocedural_process_join_result_id(result)
    )
    validate_project_interprocedural_process_join_result(
        result,
        interprocedural_taint,
        process_executions,
        graph,
        policy,
        context,
    )
    return result
