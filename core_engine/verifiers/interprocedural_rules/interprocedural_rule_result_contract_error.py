"""Fail-closed cross-contract validation for InterproceduralRuleResult."""

from ...exceptions import VerifierContractError
from ..contracts import VerificationExecutionStatus
from ..interprocedural_multihop_process_evidence import (
    MultiHopProcessJoinCompleteness,
    MultiHopProcessJoinResult,
    MultiHopProcessJoinUncertainty,
    multi_hop_process_join_result_contract_error,
)
from ..process_execution import ProcessShellMode
from ..rules import TaintRuleDefinition, taint_rule_definition_contract_error
from .constants import INTERPROCEDURAL_RULE_RESULT_SCHEMA_VERSION
from .interprocedural_rule_candidate import InterproceduralRuleCandidate
from .interprocedural_rule_candidate_contract_error import (
    interprocedural_rule_candidate_contract_error,
)
from .interprocedural_rule_candidate_id import interprocedural_rule_candidate_id
from .interprocedural_rule_candidate_message import (
    interprocedural_rule_candidate_message,
)
from .interprocedural_rule_candidate_order_key import (
    interprocedural_rule_candidate_order_key,
)
from .interprocedural_rule_exclusion import InterproceduralRuleExclusion
from .interprocedural_rule_exclusion_contract_error import (
    interprocedural_rule_exclusion_contract_error,
)
from .interprocedural_rule_exclusion_id import interprocedural_rule_exclusion_id
from .interprocedural_rule_exclusion_order_key import (
    interprocedural_rule_exclusion_order_key,
)
from .interprocedural_rule_exclusion_reason import InterproceduralRuleExclusionReason
from .interprocedural_rule_result import InterproceduralRuleResult
from .interprocedural_rule_result_id import interprocedural_rule_result_id
from .python_interprocedural_cwe78_shell_rule import (
    python_interprocedural_cwe78_shell_rule,
)


def interprocedural_rule_result_contract_error(
    result: object,
    join_result: object,
    rule: object,
) -> str | None:
    """Return the first result, join, or rule cross-contract violation."""

    if not isinstance(result, InterproceduralRuleResult):
        return f"Expected InterproceduralRuleResult, got {type(result).__name__}."
    if not isinstance(join_result, MultiHopProcessJoinResult):
        return f"Expected MultiHopProcessJoinResult, got {type(join_result).__name__}."
    join_error = multi_hop_process_join_result_contract_error(join_result)
    if join_error is not None:
        return f"Supplied MultiHopProcessJoinResult is invalid: {join_error}"
    if not isinstance(rule, TaintRuleDefinition):
        return f"Expected TaintRuleDefinition, got {type(rule).__name__}."
    rule_error = taint_rule_definition_contract_error(rule)
    if rule_error is not None:
        return f"Supplied taint rule is invalid: {rule_error}"
    try:
        canonical_rule = python_interprocedural_cwe78_shell_rule()
    except VerifierContractError as error:
        return f"Canonical interprocedural CWE-78 rule failed to build: {error}"
    if rule != canonical_rule:
        return (
            "Supplied rule does not structurally match the one reviewed "
            "interprocedural CWE-78 profile."
        )

    if (
        result.rule_result_schema_version != INTERPROCEDURAL_RULE_RESULT_SCHEMA_VERSION
        or not isinstance(result.result_id, str)
        or len(result.result_id) != 64
        or result.multi_hop_result_id != join_result.result_id
        or result.rule_id != rule.rule_id
        or result.rule_version != rule.rule_version
        or result.cwe_id != rule.cwe_id
    ):
        return "InterproceduralRuleResult schema, join, or rule identity is malformed."

    sink_argument_indices_by_target = {
        sink.target_path: frozenset(sink.argument_indices) for sink in rule.sinks
    }
    expected_message = interprocedural_rule_candidate_message(rule)

    expected_candidates_by_evidence_id: dict[str, InterproceduralRuleCandidate] = {}
    expected_exclusions_by_evidence_id: dict[str, InterproceduralRuleExclusion] = {}
    for evidence in join_result.evidence:
        sink_target_path = evidence.multi_hop_flow.sink_target_path
        sink_argument_index = evidence.multi_hop_flow.sink_argument_index
        if sink_argument_index not in sink_argument_indices_by_target.get(
            sink_target_path, frozenset()
        ):
            reason = InterproceduralRuleExclusionReason.SINK_NOT_COVERED_BY_RULE
            expected_exclusions_by_evidence_id[evidence.evidence_id] = (
                InterproceduralRuleExclusion(
                    exclusion_id=interprocedural_rule_exclusion_id(
                        evidence.evidence_id, reason
                    ),
                    evidence_id=evidence.evidence_id,
                    reason=reason,
                )
            )
            continue
        if evidence.process_invocation.shell_mode is not ProcessShellMode.ENABLED:
            reason = InterproceduralRuleExclusionReason.PROCESS_SHAPE_OUTSIDE_SUPPORTED_PROFILE
            expected_exclusions_by_evidence_id[evidence.evidence_id] = (
                InterproceduralRuleExclusion(
                    exclusion_id=interprocedural_rule_exclusion_id(
                        evidence.evidence_id, reason
                    ),
                    evidence_id=evidence.evidence_id,
                    reason=reason,
                )
            )
            continue
        expected_candidates_by_evidence_id[evidence.evidence_id] = (
            InterproceduralRuleCandidate(
                candidate_id=interprocedural_rule_candidate_id(rule, evidence),
                rule_id=rule.rule_id,
                rule_version=rule.rule_version,
                cwe_id=rule.cwe_id,
                evidence=evidence,
                message=expected_message,
            )
        )

    if not isinstance(result.candidates, tuple) or any(
        not isinstance(value, InterproceduralRuleCandidate)
        for value in result.candidates
    ):
        return (
            "InterproceduralRuleResult.candidates must be a tuple of contract values."
        )
    for candidate in result.candidates:
        error = interprocedural_rule_candidate_contract_error(candidate)
        if error is not None:
            return error
        expected = expected_candidates_by_evidence_id.get(
            candidate.evidence.evidence_id
        )
        if expected is None or expected != candidate:
            return "InterproceduralRuleResult contains an unexpected or malformed candidate."
    if result.candidates != tuple(
        sorted(result.candidates, key=interprocedural_rule_candidate_order_key)
    ) or {c.evidence.evidence_id for c in result.candidates} != set(
        expected_candidates_by_evidence_id
    ):
        return (
            "InterproceduralRuleResult candidates must exactly cover eligible evidence."
        )

    if not isinstance(result.exclusions, tuple) or any(
        not isinstance(value, InterproceduralRuleExclusion)
        for value in result.exclusions
    ):
        return (
            "InterproceduralRuleResult.exclusions must be a tuple of contract values."
        )
    for exclusion in result.exclusions:
        error = interprocedural_rule_exclusion_contract_error(exclusion)
        if error is not None:
            return error
        expected_exclusion = expected_exclusions_by_evidence_id.get(
            exclusion.evidence_id
        )
        if expected_exclusion is None or expected_exclusion != exclusion:
            return "InterproceduralRuleResult contains an unexpected or malformed exclusion."
    if result.exclusions != tuple(
        sorted(result.exclusions, key=interprocedural_rule_exclusion_order_key)
    ) or {e.evidence_id for e in result.exclusions} != set(
        expected_exclusions_by_evidence_id
    ):
        return "InterproceduralRuleResult exclusions must exactly cover ruled-out evidence."

    candidate_evidence_ids = {c.evidence.evidence_id for c in result.candidates}
    exclusion_evidence_ids = {e.evidence_id for e in result.exclusions}
    all_evidence_ids = {value.evidence_id for value in join_result.evidence}
    if (
        candidate_evidence_ids & exclusion_evidence_ids
        or (candidate_evidence_ids | exclusion_evidence_ids) != all_evidence_ids
    ):
        return (
            "InterproceduralRuleResult must partition every join-result evidence "
            "record into exactly one of candidates or exclusions."
        )

    if not isinstance(result.uncertainties, tuple) or any(
        not isinstance(value, MultiHopProcessJoinUncertainty)
        for value in result.uncertainties
    ):
        return "InterproceduralRuleResult.uncertainties must be a tuple of contract values."
    if result.uncertainties != join_result.uncertainties:
        return (
            "InterproceduralRuleResult.uncertainties must exactly match the "
            "upstream join result's own uncertainties, unchanged."
        )

    if not isinstance(result.execution_status, VerificationExecutionStatus) or (
        result.execution_status
        not in {
            VerificationExecutionStatus.COMPLETE,
            VerificationExecutionStatus.PARTIAL,
        }
    ):
        return "InterproceduralRuleResult.execution_status is malformed."
    expected_status = (
        VerificationExecutionStatus.PARTIAL
        if join_result.completeness is MultiHopProcessJoinCompleteness.PARTIAL
        else VerificationExecutionStatus.COMPLETE
    )
    if result.execution_status is not expected_status:
        return (
            "InterproceduralRuleResult.execution_status must mirror the upstream "
            "MultiHopProcessJoinResult.completeness, not be derived from "
            "uncertainties or exclusions alone."
        )

    expected_id = interprocedural_rule_result_id(
        result.rule_result_schema_version,
        result.multi_hop_result_id,
        result.rule_id,
        result.rule_version,
        result.cwe_id,
        result.execution_status,
        result.candidates,
        result.exclusions,
        result.uncertainties,
    )
    if result.result_id != expected_id:
        return (
            f"InterproceduralRuleResult.result_id digest mismatch: "
            f"expected '{expected_id}', got '{result.result_id}'."
        )

    return None
