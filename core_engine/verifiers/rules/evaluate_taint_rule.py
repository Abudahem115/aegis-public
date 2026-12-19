"""Apply one versioned rule to bounded taint facts without a solver."""

from ...exceptions import VerifierContractError, VerifierResourceLimitError
from ..contracts import VerificationExecutionStatus
from ..taint import ModuleTaint, module_taint_structure_contract_error
from .constants import TAINT_RULE_RESULT_SCHEMA_VERSION
from .limits import (
    MAX_RULE_CANDIDATES_PER_MODULE,
    MAX_RULE_FACT_INSPECTIONS_PER_MODULE,
    MAX_RULE_UNCERTAINTIES_PER_MODULE,
)
from .rule_candidate import RuleCandidate
from .rule_candidate_order_key import rule_candidate_order_key
from .rule_uncertainty import RuleUncertainty
from .rule_uncertainty_order_key import rule_uncertainty_order_key
from .taint_rule_candidate_id import taint_rule_candidate_id
from .taint_rule_candidate_message import taint_rule_candidate_message
from .taint_rule_definition import TaintRuleDefinition
from .taint_rule_result import TaintRuleResult
from .taint_rule_result_contract_error import taint_rule_result_contract_error
from .validate_taint_rule_definition import validate_taint_rule_definition


def evaluate_taint_rule(
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
) -> TaintRuleResult:
    """Classify exact eligible flows and propagate every uncertainty."""

    validate_taint_rule_definition(rule)
    structure_error = module_taint_structure_contract_error(
        module_taint,
        rule.taint_policy,
    )
    if structure_error is not None:
        raise VerifierContractError(
            "Taint rule received an invalid ModuleTaint.",
            structure_error,
        )
    if module_taint.language_id is not rule.language_id:
        raise VerifierContractError(
            "Taint rule language does not match the analyzed module."
        )
    arguments_by_sink = {
        sink.target_path: frozenset(sink.argument_indices) for sink in rule.sinks
    }
    candidates: list[RuleCandidate] = []
    uncertainties: list[RuleUncertainty] = []
    inspections = 0
    for function in module_taint.functions:
        for flow in function.flows:
            inspections += 1
            if inspections > MAX_RULE_FACT_INSPECTIONS_PER_MODULE:
                raise VerifierResourceLimitError(
                    "Taint rule fact-inspection budget exceeded.",
                    f"Rule: {rule.rule_id}@{rule.rule_version}.",
                )
            if flow.sink_argument_index not in arguments_by_sink.get(
                flow.sink_target_path,
                (),
            ):
                continue
            candidates.append(
                RuleCandidate(
                    candidate_id=taint_rule_candidate_id(rule, flow.flow_id),
                    rule_id=rule.rule_id,
                    rule_version=rule.rule_version,
                    cwe_id=rule.cwe_id,
                    module_id=module_taint.module_id,
                    function_definition_id=function.definition_id,
                    taint_flow_id=flow.flow_id,
                    source_target_path=flow.source_target_path,
                    source_span=flow.source_span,
                    sink_target_path=flow.sink_target_path,
                    sink_span=flow.sink_span,
                    sink_argument_index=flow.sink_argument_index,
                    evidence_definition_ids=flow.definition_chain,
                    message=taint_rule_candidate_message(rule),
                )
            )
            if len(candidates) > MAX_RULE_CANDIDATES_PER_MODULE:
                raise VerifierResourceLimitError(
                    "Taint rule candidate budget exceeded.",
                    f"Rule: {rule.rule_id}@{rule.rule_version}.",
                )
        for unsupported in function.unsupported:
            inspections += 1
            if inspections > MAX_RULE_FACT_INSPECTIONS_PER_MODULE:
                raise VerifierResourceLimitError(
                    "Taint rule fact-inspection budget exceeded.",
                    f"Rule: {rule.rule_id}@{rule.rule_version}.",
                )
            uncertainties.append(
                RuleUncertainty(
                    function_definition_id=function.definition_id,
                    syntax_kind=unsupported.syntax_kind,
                    span=unsupported.span,
                    reason=unsupported.reason,
                )
            )
            if len(uncertainties) > MAX_RULE_UNCERTAINTIES_PER_MODULE:
                raise VerifierResourceLimitError(
                    "Taint rule uncertainty budget exceeded.",
                    f"Rule: {rule.rule_id}@{rule.rule_version}.",
                )
    ordered_candidates = tuple(sorted(candidates, key=rule_candidate_order_key))
    ordered_uncertainties = tuple(
        sorted(set(uncertainties), key=rule_uncertainty_order_key)
    )
    result = TaintRuleResult(
        rule_result_schema_version=TAINT_RULE_RESULT_SCHEMA_VERSION,
        taint_schema_version=module_taint.taint_schema_version,
        module_id=module_taint.module_id,
        path=module_taint.path,
        source_sha256=module_taint.source_sha256,
        language_id=module_taint.language_id,
        policy_id=module_taint.policy_id,
        policy_version=module_taint.policy_version,
        policy_sha256=module_taint.policy_sha256,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        cwe_id=rule.cwe_id,
        execution_status=(
            VerificationExecutionStatus.PARTIAL
            if ordered_uncertainties
            else VerificationExecutionStatus.COMPLETE
        ),
        candidates=ordered_candidates,
        uncertainties=ordered_uncertainties,
    )
    error = taint_rule_result_contract_error(result, module_taint, rule)
    if error is not None:
        raise VerifierContractError(
            "Taint rule result validation failed.",
            error,
        )
    return result
