"""Fail-closed contract verification for MultiHopProcessJoinResult."""

from .constants import MULTI_HOP_PROCESS_JOIN_SCHEMA_VERSION
from .multi_hop_process_evidence_completeness import MultiHopProcessEvidenceCompleteness
from .multi_hop_process_evidence_contract_error import (
    multi_hop_process_evidence_contract_error,
)
from .multi_hop_process_evidence_order_key import multi_hop_process_evidence_order_key
from .multi_hop_process_join_completeness import MultiHopProcessJoinCompleteness
from .multi_hop_process_join_result import MultiHopProcessJoinResult
from .multi_hop_process_join_result_id import multi_hop_process_join_result_id
from .multi_hop_process_join_uncertainty_contract_error import (
    multi_hop_process_join_uncertainty_contract_error,
)
from .multi_hop_process_join_uncertainty_order_key import (
    multi_hop_process_join_uncertainty_order_key,
)


def multi_hop_process_join_result_contract_error(
    result: MultiHopProcessJoinResult,
) -> str | None:
    """Validate MultiHopProcessJoinResult invariants."""

    if not isinstance(result, MultiHopProcessJoinResult):
        return f"Expected MultiHopProcessJoinResult, got {type(result).__name__}."
    if (
        not isinstance(result.schema_version, str)
        or result.schema_version != MULTI_HOP_PROCESS_JOIN_SCHEMA_VERSION
    ):
        return (
            f"MultiHopProcessJoinResult.schema_version must be "
            f"'{MULTI_HOP_PROCESS_JOIN_SCHEMA_VERSION}'."
        )
    if not isinstance(result.result_id, str) or len(result.result_id) != 64:
        return "MultiHopProcessJoinResult.result_id must be a 64-character SHA-256 hex string."
    if (
        not isinstance(result.multi_hop_result_id, str)
        or not result.multi_hop_result_id
    ):
        return (
            "MultiHopProcessJoinResult.multi_hop_result_id must be a non-empty string."
        )

    if not isinstance(result.evidence, tuple):
        return "MultiHopProcessJoinResult.evidence must be a tuple."
    for value in result.evidence:
        error = multi_hop_process_evidence_contract_error(value)
        if error is not None:
            return error
    sorted_evidence = tuple(
        sorted(result.evidence, key=multi_hop_process_evidence_order_key)
    )
    if result.evidence != sorted_evidence:
        return "MultiHopProcessJoinResult.evidence must be canonically ordered."
    evidence_flow_ids = [value.multi_hop_flow.flow_id for value in result.evidence]
    if len(evidence_flow_ids) != len(set(evidence_flow_ids)):
        return "MultiHopProcessJoinResult.evidence contains more than one record for the same flow."

    if not isinstance(result.uncertainties, tuple):
        return "MultiHopProcessJoinResult.uncertainties must be a tuple."
    for value in result.uncertainties:
        error = multi_hop_process_join_uncertainty_contract_error(value)
        if error is not None:
            return error
    sorted_uncertainties = tuple(
        sorted(result.uncertainties, key=multi_hop_process_join_uncertainty_order_key)
    )
    if result.uncertainties != sorted_uncertainties:
        return "MultiHopProcessJoinResult.uncertainties must be canonically ordered."
    uncertainty_flow_ids = [value.multi_hop_flow_id for value in result.uncertainties]
    if len(uncertainty_flow_ids) != len(set(uncertainty_flow_ids)):
        return (
            "MultiHopProcessJoinResult.uncertainties contains more than one "
            "record for the same flow."
        )

    if set(evidence_flow_ids) & set(uncertainty_flow_ids):
        return (
            "MultiHopProcessJoinResult has a flow present in both evidence "
            "and uncertainties."
        )

    if not isinstance(result.completeness, MultiHopProcessJoinCompleteness):
        return (
            "MultiHopProcessJoinResult.completeness must be a "
            "MultiHopProcessJoinCompleteness member."
        )
    expected_completeness = (
        MultiHopProcessJoinCompleteness.COMPLETE
        if (
            not result.uncertainties
            and all(
                value.completeness is MultiHopProcessEvidenceCompleteness.COMPLETE
                for value in result.evidence
            )
        )
        else MultiHopProcessJoinCompleteness.PARTIAL
    )
    if result.completeness is not expected_completeness:
        return (
            "MultiHopProcessJoinResult.completeness must be COMPLETE only when "
            "there are no uncertainties and every evidence record is COMPLETE."
        )

    if not isinstance(result.limitations, tuple):
        return "MultiHopProcessJoinResult.limitations must be a tuple."
    for value in result.limitations:
        if not isinstance(value, str) or not value:
            return (
                "MultiHopProcessJoinResult.limitations must contain non-empty strings."
            )

    expected_id = multi_hop_process_join_result_id(
        result.schema_version,
        result.multi_hop_result_id,
        result.evidence,
        result.uncertainties,
        result.completeness,
        result.limitations,
    )
    if result.result_id != expected_id:
        return (
            f"MultiHopProcessJoinResult.result_id digest mismatch: "
            f"expected '{expected_id}', got '{result.result_id}'."
        )

    return None
