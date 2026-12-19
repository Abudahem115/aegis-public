"""Bridge joining terminal multi-hop taint flows to matching process invocations."""

from ...exceptions import VerifierContractError
from ...parsers import SourceSpan
from ..interprocedural_multihop import (
    MultiHopCompleteness,
    MultiHopFlow,
    ProjectMultiHopTaint,
    validate_project_multi_hop_taint,
)
from ..process_execution import (
    ModuleProcessExecution,
    ProcessExecutionCompleteness,
    ProcessInvocationEvaluation,
    module_process_execution_id,
    process_invocation_evaluation_contract_error,
)
from .constants import (
    MULTI_HOP_PROCESS_JOIN_LIMITATIONS,
    MULTI_HOP_PROCESS_JOIN_SCHEMA_VERSION,
)
from .multi_hop_process_evidence import MultiHopProcessEvidence
from .multi_hop_process_evidence_completeness import MultiHopProcessEvidenceCompleteness
from .multi_hop_process_evidence_id import multi_hop_process_evidence_id
from .multi_hop_process_evidence_order_key import multi_hop_process_evidence_order_key
from .multi_hop_process_join_completeness import MultiHopProcessJoinCompleteness
from .multi_hop_process_join_result import MultiHopProcessJoinResult
from .multi_hop_process_join_result_id import multi_hop_process_join_result_id
from .multi_hop_process_join_uncertainty import MultiHopProcessJoinUncertainty
from .multi_hop_process_join_uncertainty_id import multi_hop_process_join_uncertainty_id
from .multi_hop_process_join_uncertainty_order_key import (
    multi_hop_process_join_uncertainty_order_key,
)
from .multi_hop_process_join_uncertainty_reason import (
    MultiHopProcessJoinUncertaintyReason,
)
from .validate_multi_hop_process_join_result import (
    validate_multi_hop_process_join_result,
)

_ProcessCandidate = tuple[ModuleProcessExecution, ProcessInvocationEvaluation]
_ProcessKey = tuple[str, str, SourceSpan]


class MultiHopProcessJoinBridge:
    """Match each terminal MultiHopFlow to its exact owning ProcessInvocationEvaluation."""

    def __init__(
        self,
        multi_hop_taint: ProjectMultiHopTaint,
        process_executions: tuple[ModuleProcessExecution, ...],
    ) -> None:
        self._multi_hop_taint = multi_hop_taint
        self._process_executions = process_executions

    def build(self) -> MultiHopProcessJoinResult:
        """Return the deterministic join result over exact validated inputs."""

        validate_project_multi_hop_taint(self._multi_hop_taint)
        for mod_proc in self._process_executions:
            self._validate_owner(mod_proc)

        index = self._build_index()

        evidences: list[MultiHopProcessEvidence] = []
        uncertainties: list[MultiHopProcessJoinUncertainty] = []
        for flow in self._multi_hop_taint.flows:
            key: _ProcessKey = (
                flow.sink_module_id,
                flow.sink_definition_id,
                flow.sink_span,
            )
            candidates = self._unique_candidates(index.get(key, []))
            if len(candidates) == 0:
                uncertainties.append(
                    self._uncertainty(
                        flow,
                        MultiHopProcessJoinUncertaintyReason.TERMINAL_PROCESS_NOT_MATCHED,
                    )
                )
            elif len(candidates) == 1:
                mod_proc, invocation = candidates[0]
                evidences.append(self._evidence(flow, mod_proc, invocation))
            else:
                uncertainties.append(
                    self._uncertainty(
                        flow,
                        MultiHopProcessJoinUncertaintyReason.AMBIGUOUS_TERMINAL_PROCESS_MATCH,
                    )
                )

        ordered_evidences = tuple(
            sorted(set(evidences), key=multi_hop_process_evidence_order_key)
        )
        ordered_uncertainties = tuple(
            sorted(set(uncertainties), key=multi_hop_process_join_uncertainty_order_key)
        )

        completeness = (
            MultiHopProcessJoinCompleteness.COMPLETE
            if (
                not ordered_uncertainties
                and all(
                    value.completeness is MultiHopProcessEvidenceCompleteness.COMPLETE
                    for value in ordered_evidences
                )
            )
            else MultiHopProcessJoinCompleteness.PARTIAL
        )

        result_id = multi_hop_process_join_result_id(
            MULTI_HOP_PROCESS_JOIN_SCHEMA_VERSION,
            self._multi_hop_taint.result_id,
            ordered_evidences,
            ordered_uncertainties,
            completeness,
            MULTI_HOP_PROCESS_JOIN_LIMITATIONS,
        )
        result = MultiHopProcessJoinResult(
            schema_version=MULTI_HOP_PROCESS_JOIN_SCHEMA_VERSION,
            result_id=result_id,
            multi_hop_result_id=self._multi_hop_taint.result_id,
            evidence=ordered_evidences,
            uncertainties=ordered_uncertainties,
            completeness=completeness,
            limitations=MULTI_HOP_PROCESS_JOIN_LIMITATIONS,
        )
        validate_multi_hop_process_join_result(result)
        return result

    def _validate_owner(self, mod_proc: ModuleProcessExecution) -> None:
        """Self-contained structural check; full re-derivation is the caller's job."""

        if not isinstance(mod_proc, ModuleProcessExecution):
            raise VerifierContractError(
                "Multi-hop process join received a non-ModuleProcessExecution owner."
            )
        expected_id = module_process_execution_id(mod_proc)
        if mod_proc.result_id != expected_id:
            raise VerifierContractError(
                "ModuleProcessExecution owner failed self-consistency validation.",
                f"module_id={mod_proc.module_id}",
            )
        for invocation in mod_proc.invocations:
            error = process_invocation_evaluation_contract_error(invocation)
            if error is not None:
                raise VerifierContractError(
                    "ModuleProcessExecution owner contains an invalid process invocation.",
                    error,
                )

    def _build_index(self) -> dict[_ProcessKey, list[_ProcessCandidate]]:
        index: dict[_ProcessKey, list[_ProcessCandidate]] = {}
        for mod_proc in self._process_executions:
            for invocation in mod_proc.invocations:
                key: _ProcessKey = (
                    mod_proc.module_id,
                    invocation.function_definition_id,
                    invocation.span,
                )
                index.setdefault(key, []).append((mod_proc, invocation))
        return index

    def _unique_candidates(
        self,
        candidates: list[_ProcessCandidate],
    ) -> list[_ProcessCandidate]:
        by_evaluation_id: dict[str, _ProcessCandidate] = {}
        for mod_proc, invocation in candidates:
            existing = by_evaluation_id.get(invocation.evaluation_id)
            if existing is None:
                by_evaluation_id[invocation.evaluation_id] = (mod_proc, invocation)
                continue
            existing_mod_proc, existing_invocation = existing
            if (
                existing_invocation != invocation
                or existing_mod_proc.module_id != mod_proc.module_id
                or existing_mod_proc.source_sha256 != mod_proc.source_sha256
                or existing_mod_proc.context_sha256 != mod_proc.context_sha256
            ):
                raise VerifierContractError(
                    "Two process invocations share one evaluation_id but "
                    "disagree on content or owning-module provenance.",
                    f"evaluation_id={invocation.evaluation_id}",
                )
        return list(by_evaluation_id.values())

    def _evidence(
        self,
        flow: MultiHopFlow,
        mod_proc: ModuleProcessExecution,
        invocation: ProcessInvocationEvaluation,
    ) -> MultiHopProcessEvidence:
        completeness = (
            MultiHopProcessEvidenceCompleteness.COMPLETE
            if (
                flow.completeness is MultiHopCompleteness.COMPLETE
                and invocation.completeness is ProcessExecutionCompleteness.COMPLETE
            )
            else MultiHopProcessEvidenceCompleteness.PARTIAL
        )
        evidence_id = multi_hop_process_evidence_id(
            flow,
            invocation,
            mod_proc.module_id,
            mod_proc.source_sha256,
            mod_proc.context_sha256,
            completeness,
        )
        return MultiHopProcessEvidence(
            evidence_id=evidence_id,
            multi_hop_flow=flow,
            process_invocation=invocation,
            process_module_id=mod_proc.module_id,
            process_source_sha256=mod_proc.source_sha256,
            process_context_sha256=mod_proc.context_sha256,
            completeness=completeness,
        )

    def _uncertainty(
        self,
        flow: MultiHopFlow,
        reason: MultiHopProcessJoinUncertaintyReason,
    ) -> MultiHopProcessJoinUncertainty:
        uncertainty_id = multi_hop_process_join_uncertainty_id(
            flow.flow_id,
            reason,
            flow.sink_module_id,
            flow.sink_definition_id,
            flow.sink_span,
        )
        return MultiHopProcessJoinUncertainty(
            uncertainty_id=uncertainty_id,
            multi_hop_flow_id=flow.flow_id,
            reason=reason,
            sink_module_id=flow.sink_module_id,
            sink_definition_id=flow.sink_definition_id,
            sink_span=flow.sink_span,
        )
