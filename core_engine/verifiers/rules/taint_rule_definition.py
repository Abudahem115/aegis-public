"""Immutable versioned pre-solver taint rule definition."""

from dataclasses import dataclass

from ...parsers import LanguageId
from ..taint import TaintPolicy
from .taint_rule_sink import TaintRuleSink


@dataclass(frozen=True, slots=True)
class TaintRuleDefinition:
    """Classify selected policy flows without claiming solver proof."""

    rule_schema_version: str
    rule_id: str
    rule_version: str
    cwe_id: str
    language_id: LanguageId
    title: str
    analysis_profile_id: str
    analysis_profile_version: str
    taint_policy: TaintPolicy
    sinks: tuple[TaintRuleSink, ...]
