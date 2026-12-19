"""Classify joined multi-hop process evidence against the reviewed CWE-78 rule."""

from ...exceptions import VerifierContractError
from ..contracts import VerificationExecutionStatus
from ..interprocedural_multihop_process_evidence import (
    MultiHopProcessJoinCompleteness,
    MultiHopProcessJoinResult,
    validate_multi_hop_process_join_result,
)
from ..process_execution import ProcessShellMode
from ..rules import TaintRuleDefinition, validate_taint_rule_definition
from .constants import INTERPROCEDURAL_RULE_RESULT_SCHEMA_VERSION
from .interprocedural_rule_candidate import InterproceduralRuleCandidate
from .interprocedural_rule_candidate_id import interprocedural_rule_candidate_id
from .interprocedural_rule_candidate_message import (
    interprocedural_rule_candidate_message,
)
from .interprocedural_rule_candidate_order_key import (
    interprocedural_rule_candidate_order_key,
)
from .interprocedural_rule_exclusion import InterproceduralRuleExclusion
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
from .validate_interprocedural_rule_result import validate_interprocedural_rule_result


def classify_interprocedural_cwe78(
    join_result: MultiHopProcessJoinResult,
    rule: TaintRuleDefinition,
) -> InterproceduralRuleResult:
    """Classify every joined evidence record exactly once, none dropped silently."""

    validate_multi_hop_process_join_result(join_result)
    validate_taint_rule_definition(rule)
    if rule != python_interprocedural_cwe78_shell_rule():
        raise VerifierContractError(
            "Interprocedural CWE-78 classifier does not support this rule identity.",
            f"rule_id={rule.rule_id}, rule_version={rule.rule_version}.",
        )

    sink_argument_indices_by_target = {
        sink.target_path: frozenset(sink.argument_indices) for sink in rule.sinks
    }

    candidates: list[InterproceduralRuleCandidate] = []
    exclusions: list[InterproceduralRuleExclusion] = []
    for evidence in join_result.evidence:
        sink_target_path = evidence.multi_hop_flow.sink_target_path
        sink_argument_index = evidence.multi_hop_flow.sink_argument_index
        sink_is_covered = sink_argument_index in sink_argument_indices_by_target.get(
            sink_target_path, frozenset()
        )
        if not sink_is_covered:
            exclusions.append(
                InterproceduralRuleExclusion(
                    exclusion_id=interprocedural_rule_exclusion_id(
                        evidence.evidence_id,
                        InterproceduralRuleExclusionReason.SINK_NOT_COVERED_BY_RULE,
                    ),
                    evidence_id=evidence.evidence_id,
                    reason=InterproceduralRuleExclusionReason.SINK_NOT_COVERED_BY_RULE,
                )
            )
            continue

        # Structural, taint-independent process semantics only: shell_mode is
        # established from the invocation's own syntax, not from a locally
        # tracked/tainted operand -- unlike control_kinds, which is always
        # empty for interprocedural evidence by construction and therefore
        # unusable here. Any other shape (shell=False, explicit "sh -c" under
        # shell=False, UNKNOWN) is an explicitly deferred profile, not a
        # proven-safe classification.
        if evidence.process_invocation.shell_mode is not ProcessShellMode.ENABLED:
            exclusions.append(
                InterproceduralRuleExclusion(
                    exclusion_id=interprocedural_rule_exclusion_id(
                        evidence.evidence_id,
                        InterproceduralRuleExclusionReason.PROCESS_SHAPE_OUTSIDE_SUPPORTED_PROFILE,
                    ),
                    evidence_id=evidence.evidence_id,
                    reason=InterproceduralRuleExclusionReason.PROCESS_SHAPE_OUTSIDE_SUPPORTED_PROFILE,
                )
            )
            continue

        candidates.append(
            InterproceduralRuleCandidate(
                candidate_id=interprocedural_rule_candidate_id(rule, evidence),
                rule_id=rule.rule_id,
                rule_version=rule.rule_version,
                cwe_id=rule.cwe_id,
                evidence=evidence,
                message=interprocedural_rule_candidate_message(rule),
            )
        )

    ordered_candidates = tuple(
        sorted(candidates, key=interprocedural_rule_candidate_order_key)
    )
    ordered_exclusions = tuple(
        sorted(exclusions, key=interprocedural_rule_exclusion_order_key)
    )

    execution_status = (
        VerificationExecutionStatus.PARTIAL
        if join_result.completeness is MultiHopProcessJoinCompleteness.PARTIAL
        else VerificationExecutionStatus.COMPLETE
    )

    result_id = interprocedural_rule_result_id(
        INTERPROCEDURAL_RULE_RESULT_SCHEMA_VERSION,
        join_result.result_id,
        rule.rule_id,
        rule.rule_version,
        rule.cwe_id,
        execution_status,
        ordered_candidates,
        ordered_exclusions,
        join_result.uncertainties,
    )
    result = InterproceduralRuleResult(
        rule_result_schema_version=INTERPROCEDURAL_RULE_RESULT_SCHEMA_VERSION,
        result_id=result_id,
        multi_hop_result_id=join_result.result_id,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        cwe_id=rule.cwe_id,
        execution_status=execution_status,
        candidates=ordered_candidates,
        exclusions=ordered_exclusions,
        uncertainties=join_result.uncertainties,
    )
    validate_interprocedural_rule_result(result, join_result, rule)
    return result
