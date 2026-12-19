"""Fail-closed contract verification for PythonProjectVerificationConfig."""

from ...parsers import LanguageId
from ..neutralization import ShellProfile
from ..process_execution import ProcessPlatformProfile
from ..rules import TaintRuleDefinition, taint_rule_definition_contract_error
from .constants import PROJECT_VERIFICATION_SCHEMA_VERSION
from .limits import MAX_RULES_PER_CONFIG
from .python_project_verification_config import PythonProjectVerificationConfig
from .python_project_verification_config_id import python_project_verification_config_id
from .python_project_verification_config_rule_order_key import (
    python_project_verification_config_rule_order_key,
)


def python_project_verification_config_contract_error(
    config: PythonProjectVerificationConfig,
) -> str | None:
    """Validate PythonProjectVerificationConfig invariants."""

    if not isinstance(config, PythonProjectVerificationConfig):
        return f"Expected PythonProjectVerificationConfig, got {type(config).__name__}."
    if config.config_schema_version != PROJECT_VERIFICATION_SCHEMA_VERSION:
        return (
            "PythonProjectVerificationConfig.config_schema_version must be "
            f"'{PROJECT_VERIFICATION_SCHEMA_VERSION}'."
        )
    if not isinstance(config.language_id, LanguageId):
        return (
            "PythonProjectVerificationConfig.language_id must be a LanguageId member."
        )

    for field_name, rules in (
        ("interprocedural_rules", config.interprocedural_rules),
        ("intraprocedural_rules", config.intraprocedural_rules),
    ):
        if (
            not isinstance(rules, tuple)
            or len(rules) > MAX_RULES_PER_CONFIG
            or any(not isinstance(r, TaintRuleDefinition) for r in rules)
        ):
            return (
                f"PythonProjectVerificationConfig.{field_name} must be a bounded tuple."
            )
        for rule in rules:
            rule_error = taint_rule_definition_contract_error(rule)
            if rule_error is not None:
                return (
                    f"PythonProjectVerificationConfig.{field_name} contains "
                    f"an invalid rule: {rule_error}"
                )
        sorted_rules = tuple(
            sorted(rules, key=python_project_verification_config_rule_order_key)
        )
        if rules != sorted_rules:
            return (
                f"PythonProjectVerificationConfig.{field_name} must be "
                "explicitly ordered."
            )
        rule_keys = tuple((r.rule_id, r.rule_version) for r in rules)
        if len(rule_keys) != len(set(rule_keys)):
            return (
                f"PythonProjectVerificationConfig.{field_name} must not "
                "contain duplicates."
            )

    if not config.interprocedural_rules and not config.intraprocedural_rules:
        return (
            "PythonProjectVerificationConfig must declare at least one rule "
            "in interprocedural_rules or intraprocedural_rules."
        )

    if not isinstance(config.shell_profile, ShellProfile):
        return "PythonProjectVerificationConfig.shell_profile must be a ShellProfile member."
    if not isinstance(config.process_platform_profile, ProcessPlatformProfile):
        return (
            "PythonProjectVerificationConfig.process_platform_profile must be a "
            "ProcessPlatformProfile member."
        )

    expected_id = python_project_verification_config_id(
        config.config_schema_version,
        config.language_id,
        config.interprocedural_rules,
        config.intraprocedural_rules,
        config.shell_profile,
        config.process_platform_profile,
    )
    if config.config_id != expected_id:
        return (
            f"PythonProjectVerificationConfig.config_id mismatch: "
            f"expected '{expected_id}', got '{config.config_id!r}'."
        )

    return None
