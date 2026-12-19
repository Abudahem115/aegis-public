"""Fail-closed validation for one pre-solver taint rule result."""

import re

from ...parsers import LanguageId
from ...parsers.source_span_is_within import source_span_is_within
from ..contracts import VerificationExecutionStatus
from ..taint import (
    ModuleTaint,
    TaintFlow,
    module_taint_structure_contract_error,
)
from .constants import TAINT_RULE_RESULT_SCHEMA_VERSION
from .limits import (
    MAX_CANDIDATE_ID_LENGTH,
    MAX_CANDIDATE_MESSAGE_LENGTH,
    MAX_RULE_CANDIDATES_PER_MODULE,
    MAX_RULE_UNCERTAINTIES_PER_MODULE,
)
from .rule_candidate import RuleCandidate
from .rule_candidate_order_key import rule_candidate_order_key
from .rule_uncertainty import RuleUncertainty
from .rule_uncertainty_order_key import rule_uncertainty_order_key
from .taint_rule_candidate_id import taint_rule_candidate_id
from .taint_rule_candidate_message import taint_rule_candidate_message
from .taint_rule_definition import TaintRuleDefinition
from .taint_rule_definition_contract_error import (
    taint_rule_definition_contract_error,
)
from .taint_rule_result import TaintRuleResult


def taint_rule_result_contract_error(
    result: object,
    module_taint: object,
    rule: object,
) -> str | None:
    """Return the first result, rule, or Taint cross-contract violation."""

    if not isinstance(result, TaintRuleResult):
        return f"Expected TaintRuleResult, got {type(result).__name__}."
    if not isinstance(module_taint, ModuleTaint):
        return f"Expected ModuleTaint, got {type(module_taint).__name__}."
    if not isinstance(rule, TaintRuleDefinition):
        return f"Expected TaintRuleDefinition, got {type(rule).__name__}."
    rule_error = taint_rule_definition_contract_error(rule)
    if rule_error is not None:
        return f"Supplied taint rule is invalid: {rule_error}"
    taint_error = module_taint_structure_contract_error(
        module_taint,
        rule.taint_policy,
    )
    if taint_error is not None:
        return f"Supplied ModuleTaint is invalid: {taint_error}"
    if (
        result.rule_result_schema_version != TAINT_RULE_RESULT_SCHEMA_VERSION
        or result.taint_schema_version != module_taint.taint_schema_version
        or not isinstance(result.module_id, str)
        or not result.module_id
        or "\x00" in result.module_id
        or result.module_id != module_taint.module_id
        or not isinstance(result.path, str)
        or not result.path
        or "\x00" in result.path
        or result.path != module_taint.path
        or not isinstance(result.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", result.source_sha256) is None
        or result.source_sha256 != module_taint.source_sha256
        or not isinstance(result.language_id, LanguageId)
        or result.language_id is not module_taint.language_id
        or result.language_id is not rule.language_id
    ):
        return "Taint rule result schema, module, source, or language is malformed."
    if (
        result.policy_id != module_taint.policy_id
        or result.policy_id != rule.taint_policy.policy_id
        or result.policy_version != module_taint.policy_version
        or result.policy_version != rule.taint_policy.policy_version
        or not isinstance(result.policy_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", result.policy_sha256) is None
        or result.policy_sha256 != module_taint.policy_sha256
        or result.rule_id != rule.rule_id
        or result.rule_version != rule.rule_version
        or result.cwe_id != rule.cwe_id
        or not isinstance(result.execution_status, VerificationExecutionStatus)
        or result.execution_status
        not in {
            VerificationExecutionStatus.COMPLETE,
            VerificationExecutionStatus.PARTIAL,
        }
    ):
        return "Taint rule result policy, rule, CWE, or status is malformed."
    if (
        not isinstance(result.candidates, tuple)
        or len(result.candidates) > MAX_RULE_CANDIDATES_PER_MODULE
        or any(not isinstance(value, RuleCandidate) for value in result.candidates)
    ):
        return "Rule candidates must be a bounded tuple of contract values."
    flow_by_id: dict[str, tuple[str, TaintFlow]] = {}
    eligible_flow_ids: set[str] = set()
    arguments_by_sink = {
        sink.target_path: frozenset(sink.argument_indices) for sink in rule.sinks
    }
    functions_by_id = {
        function.definition_id: function for function in module_taint.functions
    }
    for function in module_taint.functions:
        for flow in function.flows:
            if flow.flow_id in flow_by_id:
                return "Taint flow identities must be unique across the module."
            flow_by_id[flow.flow_id] = (function.definition_id, flow)
            if flow.sink_argument_index in arguments_by_sink.get(
                flow.sink_target_path,
                (),
            ):
                eligible_flow_ids.add(flow.flow_id)
    candidate_ids: list[str] = []
    candidate_flow_ids: list[str] = []
    expected_message = taint_rule_candidate_message(rule)
    for candidate in result.candidates:
        candidate_ids.append(candidate.candidate_id)
        candidate_flow_ids.append(candidate.taint_flow_id)
        flow_owner = flow_by_id.get(candidate.taint_flow_id)
        if flow_owner is None:
            return "Rule candidate references a missing taint flow."
        function_id, flow = flow_owner
        function = functions_by_id[function_id]
        if (
            not isinstance(candidate.candidate_id, str)
            or not candidate.candidate_id
            or "\x00" in candidate.candidate_id
            or len(candidate.candidate_id) > MAX_CANDIDATE_ID_LENGTH
            or candidate.candidate_id != taint_rule_candidate_id(rule, flow.flow_id)
            or candidate.rule_id != rule.rule_id
            or candidate.rule_version != rule.rule_version
            or candidate.cwe_id != rule.cwe_id
            or candidate.module_id != module_taint.module_id
            or candidate.function_definition_id != function_id
            or candidate.taint_flow_id not in eligible_flow_ids
            or candidate.source_target_path != flow.source_target_path
            or candidate.source_span != flow.source_span
            or candidate.sink_target_path != flow.sink_target_path
            or candidate.sink_span != flow.sink_span
            or not source_span_is_within(candidate.source_span, function.span)
            or not source_span_is_within(candidate.sink_span, function.span)
            or candidate.sink_argument_index != flow.sink_argument_index
            or not isinstance(candidate.evidence_definition_ids, tuple)
            or any(
                not isinstance(value, str) or not value or "\x00" in value
                for value in candidate.evidence_definition_ids
            )
            or candidate.evidence_definition_ids != flow.definition_chain
            or not isinstance(candidate.message, str)
            or not candidate.message
            or "\x00" in candidate.message
            or len(candidate.message) > MAX_CANDIDATE_MESSAGE_LENGTH
            or candidate.message != expected_message
        ):
            return "Taint rule result contains a malformed candidate."
    if (
        result.candidates
        != tuple(sorted(result.candidates, key=rule_candidate_order_key))
        or len(candidate_ids) != len(set(candidate_ids))
        or len(candidate_flow_ids) != len(set(candidate_flow_ids))
        or set(candidate_flow_ids) != eligible_flow_ids
    ):
        return "Rule candidates must exactly cover eligible flows in stable order."
    if (
        not isinstance(result.uncertainties, tuple)
        or len(result.uncertainties) > MAX_RULE_UNCERTAINTIES_PER_MODULE
        or any(not isinstance(value, RuleUncertainty) for value in result.uncertainties)
    ):
        return "Rule uncertainty must be a bounded tuple of contract values."
    for value in result.uncertainties:
        function = functions_by_id.get(value.function_definition_id)
        if (
            function is None
            or not isinstance(value.syntax_kind, str)
            or not value.syntax_kind
            or "\x00" in value.syntax_kind
            or not isinstance(value.reason, str)
            or not value.reason
            or "\x00" in value.reason
            or not source_span_is_within(value.span, function.span)
        ):
            return "Taint rule result contains malformed uncertainty."
    expected_uncertainties = tuple(
        sorted(
            (
                RuleUncertainty(
                    function_definition_id=function.definition_id,
                    syntax_kind=unsupported.syntax_kind,
                    span=unsupported.span,
                    reason=unsupported.reason,
                )
                for function in module_taint.functions
                for unsupported in function.unsupported
            ),
            key=rule_uncertainty_order_key,
        )
    )
    if result.uncertainties != expected_uncertainties or len(
        result.uncertainties
    ) != len(set(result.uncertainties)):
        return "Rule result must preserve every unique Taint uncertainty."
    expected_status = (
        VerificationExecutionStatus.PARTIAL
        if expected_uncertainties
        else VerificationExecutionStatus.COMPLETE
    )
    if result.execution_status is not expected_status:
        return "Rule execution status must agree with propagated uncertainty."
    return None
