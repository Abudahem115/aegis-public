"""Fail-closed validation for one pre-solver taint rule."""

import re

from ...parsers import LanguageId
from ..taint import TaintPolicy, taint_policy_contract_error
from .constants import TAINT_RULE_SCHEMA_VERSION
from .limits import (
    MAX_CWE_ID_LENGTH,
    MAX_RULE_ARGUMENT_INDICES_PER_SINK,
    MAX_RULE_ID_LENGTH,
    MAX_RULE_SINK_ARGUMENT_INDEX,
    MAX_RULE_SINKS,
    MAX_RULE_TITLE_LENGTH,
    MAX_RULE_VERSION_LENGTH,
)
from .taint_rule_definition import TaintRuleDefinition
from .taint_rule_sink import TaintRuleSink
from .taint_rule_sink_order_key import taint_rule_sink_order_key


def taint_rule_definition_contract_error(rule: object) -> str | None:
    """Return the first malformed or semantically inconsistent rule field."""

    if not isinstance(rule, TaintRuleDefinition):
        return f"Expected TaintRuleDefinition, got {type(rule).__name__}."
    if (
        rule.rule_schema_version != TAINT_RULE_SCHEMA_VERSION
        or not isinstance(rule.rule_id, str)
        or not rule.rule_id
        or "\x00" in rule.rule_id
        or len(rule.rule_id) > MAX_RULE_ID_LENGTH
        or not isinstance(rule.rule_version, str)
        or not rule.rule_version
        or "\x00" in rule.rule_version
        or len(rule.rule_version) > MAX_RULE_VERSION_LENGTH
        or not isinstance(rule.cwe_id, str)
        or len(rule.cwe_id) > MAX_CWE_ID_LENGTH
        or re.fullmatch(r"CWE-[1-9][0-9]*", rule.cwe_id) is None
        or not isinstance(rule.language_id, LanguageId)
        or not isinstance(rule.title, str)
        or not rule.title
        or "\x00" in rule.title
        or len(rule.title) > MAX_RULE_TITLE_LENGTH
        or not isinstance(rule.analysis_profile_id, str)
        or re.fullmatch(
            r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?",
            rule.analysis_profile_id,
        )
        is None
        or len(rule.analysis_profile_id) > MAX_RULE_ID_LENGTH
        or not isinstance(rule.analysis_profile_version, str)
        or re.fullmatch(
            r"[0-9]+\.[0-9]+\.[0-9]+",
            rule.analysis_profile_version,
        )
        is None
        or len(rule.analysis_profile_version) > MAX_RULE_VERSION_LENGTH
    ):
        return (
            "Taint rule identity, CWE, language, title, or analysis profile "
            "is malformed."
        )
    if not isinstance(rule.taint_policy, TaintPolicy):
        return "Taint rule policy must be a TaintPolicy."
    policy_error = taint_policy_contract_error(rule.taint_policy)
    if policy_error is not None:
        return f"Taint rule policy is invalid: {policy_error}"
    if (
        not isinstance(rule.sinks, tuple)
        or not rule.sinks
        or len(rule.sinks) > MAX_RULE_SINKS
        or any(not isinstance(value, TaintRuleSink) for value in rule.sinks)
    ):
        return "Taint rule sinks must be a non-empty bounded tuple."
    for sink in rule.sinks:
        if (
            not isinstance(sink.target_path, tuple)
            or not sink.target_path
            or any(
                not isinstance(part, str) or not part or "\x00" in part
                for part in sink.target_path
            )
            or sink.target_path not in rule.taint_policy.sink_call_targets
            or not isinstance(sink.argument_indices, tuple)
            or not sink.argument_indices
            or len(sink.argument_indices) > MAX_RULE_ARGUMENT_INDICES_PER_SINK
            or any(
                isinstance(index, bool)
                or not isinstance(index, int)
                or index < 0
                or index > MAX_RULE_SINK_ARGUMENT_INDEX
                for index in sink.argument_indices
            )
        ):
            return "Taint rule contains a malformed sink selection."
        if sink.argument_indices != tuple(sorted(sink.argument_indices)) or len(
            sink.argument_indices
        ) != len(set(sink.argument_indices)):
            return "Taint rule sink arguments must be unique and ordered."
    if rule.sinks != tuple(sorted(rule.sinks, key=taint_rule_sink_order_key)) or len(
        rule.sinks
    ) != len(set(rule.sinks)):
        return "Taint rule sinks must be unique and explicitly ordered."
    if {value.target_path for value in rule.sinks} != set(
        rule.taint_policy.sink_call_targets
    ):
        return "Every policy sink must have exactly one rule sink selection."
    return None
