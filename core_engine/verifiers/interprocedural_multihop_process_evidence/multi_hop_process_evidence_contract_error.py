"""Fail-closed contract verification for MultiHopProcessEvidence."""

from ..interprocedural_multihop import (
    MultiHopCompleteness,
    MultiHopFlow,
    multi_hop_flow_contract_error,
)
from ..process_execution import (
    ProcessExecutionCompleteness,
    ProcessInvocationEvaluation,
    process_invocation_evaluation_contract_error,
)
from .multi_hop_process_evidence import MultiHopProcessEvidence
from .multi_hop_process_evidence_completeness import (
    MultiHopProcessEvidenceCompleteness,
)
from .multi_hop_process_evidence_id import multi_hop_process_evidence_id


def multi_hop_process_evidence_contract_error(
    evidence: MultiHopProcessEvidence,
) -> str | None:
    """Validate MultiHopProcessEvidence invariants, including cross-object binding."""

    if not isinstance(evidence.evidence_id, str) or len(evidence.evidence_id) != 64:
        return "MultiHopProcessEvidence.evidence_id must be a 64-character SHA-256 hex string."

    if not isinstance(evidence.multi_hop_flow, MultiHopFlow):
        return "MultiHopProcessEvidence.multi_hop_flow must be a MultiHopFlow."
    flow_err = multi_hop_flow_contract_error(evidence.multi_hop_flow)
    if flow_err is not None:
        return flow_err

    if not isinstance(evidence.process_invocation, ProcessInvocationEvaluation):
        return (
            "MultiHopProcessEvidence.process_invocation must be a "
            "ProcessInvocationEvaluation."
        )
    invocation_err = process_invocation_evaluation_contract_error(
        evidence.process_invocation
    )
    if invocation_err is not None:
        return invocation_err

    flow = evidence.multi_hop_flow
    invocation = evidence.process_invocation

    # Cross-object binding: reject an evidence record that pairs a real flow
    # with a real invocation that do not actually correspond to each other.
    if invocation.function_definition_id != flow.sink_definition_id:
        return (
            "MultiHopProcessEvidence.process_invocation.function_definition_id "
            "does not match multi_hop_flow.sink_definition_id."
        )
    if (
        invocation.span.start_byte != flow.sink_span.start_byte
        or invocation.span.end_byte != flow.sink_span.end_byte
    ):
        return (
            "MultiHopProcessEvidence.process_invocation.span does not match "
            "multi_hop_flow.sink_span."
        )

    if (
        not isinstance(evidence.process_module_id, str)
        or not evidence.process_module_id
    ):
        return "MultiHopProcessEvidence.process_module_id must be a non-empty string."
    if evidence.process_module_id != flow.sink_module_id:
        return (
            "MultiHopProcessEvidence.process_module_id does not match "
            "multi_hop_flow.sink_module_id."
        )

    if (
        not isinstance(evidence.process_source_sha256, str)
        or len(evidence.process_source_sha256) != 64
        or any(c not in "0123456789abcdef" for c in evidence.process_source_sha256)
    ):
        return (
            "MultiHopProcessEvidence.process_source_sha256 must be a "
            "64-character SHA-256 hex string."
        )
    if (
        not isinstance(evidence.process_context_sha256, str)
        or len(evidence.process_context_sha256) != 64
        or any(c not in "0123456789abcdef" for c in evidence.process_context_sha256)
    ):
        return (
            "MultiHopProcessEvidence.process_context_sha256 must be a "
            "64-character SHA-256 hex string."
        )

    if not isinstance(evidence.completeness, MultiHopProcessEvidenceCompleteness):
        return (
            "MultiHopProcessEvidence.completeness must be a "
            "MultiHopProcessEvidenceCompleteness member."
        )
    expected_completeness = (
        MultiHopProcessEvidenceCompleteness.COMPLETE
        if (
            flow.completeness is MultiHopCompleteness.COMPLETE
            and invocation.completeness is ProcessExecutionCompleteness.COMPLETE
        )
        else MultiHopProcessEvidenceCompleteness.PARTIAL
    )
    if evidence.completeness is not expected_completeness:
        return (
            "MultiHopProcessEvidence.completeness must be the monotonic merge of "
            "multi_hop_flow.completeness and process_invocation.completeness."
        )

    expected_id = multi_hop_process_evidence_id(
        evidence.multi_hop_flow,
        evidence.process_invocation,
        evidence.process_module_id,
        evidence.process_source_sha256,
        evidence.process_context_sha256,
        evidence.completeness,
    )
    if evidence.evidence_id != expected_id:
        return (
            f"MultiHopProcessEvidence.evidence_id digest mismatch: "
            f"expected '{expected_id}', got '{evidence.evidence_id}'."
        )

    return None
