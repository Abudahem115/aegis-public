"""Materialize one Python project-verification config from registered rules."""

from ...exceptions import VerifierContractError
from ...parsers import LanguageId
from ..neutralization import ShellProfile
from ..process_execution import ProcessPlatformProfile
from ..project_verification import (
    PROJECT_VERIFICATION_SCHEMA_VERSION,
    PythonProjectVerificationConfig,
    python_project_verification_config_id,
    validate_python_project_verification_config,
)
from ..rules import TaintRuleDefinition
from .get_rule_manifest import get_rule_manifest
from .rule_pipeline_kind import RulePipelineKind
from .rule_reference import RuleReference
from .rule_reference_order_key import rule_reference_order_key
from .rule_registry import RuleRegistry
from .rule_release_state import RuleReleaseState
from .validate_rule_reference import validate_rule_reference


def build_python_project_verification_config_from_rule_registry(
    registry: RuleRegistry,
    selected_rules: tuple[RuleReference, ...],
    shell_profile: ShellProfile,
    process_platform_profile: ProcessPlatformProfile,
    allow_experimental: bool,
) -> PythonProjectVerificationConfig:
    """Resolve explicit versions, enforce release gates, and bind dispatch."""

    if not isinstance(selected_rules, tuple) or not selected_rules:
        raise VerifierContractError(
            "Selected verifier rules must be a non-empty unique tuple of references."
        )
    for reference in selected_rules:
        validate_rule_reference(reference)
    if len(selected_rules) != len(set(selected_rules)):
        raise VerifierContractError(
            "Selected verifier rules must not contain duplicate references."
        )
    if not isinstance(allow_experimental, bool):
        raise VerifierContractError("allow_experimental must be a bool.")
    ordered_references = tuple(sorted(selected_rules, key=rule_reference_order_key))
    interprocedural: list[TaintRuleDefinition] = []
    intraprocedural: list[TaintRuleDefinition] = []
    for reference in ordered_references:
        manifest = get_rule_manifest(registry, reference)
        definition = manifest.definition
        if definition.language_id is not LanguageId.PYTHON:
            raise VerifierContractError(
                "Python verification config cannot select a non-Python rule."
            )
        if (
            manifest.release_state is RuleReleaseState.EXPERIMENTAL
            and not allow_experimental
        ):
            raise VerifierContractError(
                "Experimental verifier rule is blocked by the release gate.",
                f"Rule: {reference.rule_id}@{reference.rule_version}.",
            )
        if manifest.pipeline_kind is RulePipelineKind.INTERPROCEDURAL_TAINT:
            interprocedural.append(definition)
        elif manifest.pipeline_kind is RulePipelineKind.INTRAPROCEDURAL_TAINT:
            intraprocedural.append(definition)
        else:
            raise VerifierContractError("Rule manifest selected an unknown pipeline.")
    interprocedural_rules = tuple(interprocedural)
    intraprocedural_rules = tuple(intraprocedural)
    config_id = python_project_verification_config_id(
        PROJECT_VERIFICATION_SCHEMA_VERSION,
        LanguageId.PYTHON,
        interprocedural_rules,
        intraprocedural_rules,
        shell_profile,
        process_platform_profile,
    )
    config = PythonProjectVerificationConfig(
        config_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
        config_id=config_id,
        language_id=LanguageId.PYTHON,
        interprocedural_rules=interprocedural_rules,
        intraprocedural_rules=intraprocedural_rules,
        shell_profile=shell_profile,
        process_platform_profile=process_platform_profile,
    )
    validate_python_project_verification_config(config)
    return config
