"""Immutable caller-supplied configuration for one Python project verification run."""

from dataclasses import dataclass

from ...parsers import LanguageId
from ..neutralization import ShellProfile
from ..process_execution import ProcessPlatformProfile
from ..rules import TaintRuleDefinition


@dataclass(frozen=True, slots=True)
class PythonProjectVerificationConfig:
    """Bind the exact rule sets and execution profiles for one run, no defaults.

    interprocedural_rules and intraprocedural_rules are explicit and separate
    -- never inferred from a shared TaintRuleDefinition tuple by sniffing
    rule_id -- because a project verifier covers both pipelines and each
    rule is dispatched to exactly one of them. Either tuple may be empty
    (skip that pipeline for this run), but not both.
    """

    config_schema_version: str
    config_id: str
    language_id: LanguageId
    interprocedural_rules: tuple[TaintRuleDefinition, ...]
    intraprocedural_rules: tuple[TaintRuleDefinition, ...]
    shell_profile: ShellProfile
    process_platform_profile: ProcessPlatformProfile
