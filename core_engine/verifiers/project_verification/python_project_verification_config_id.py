"""Deterministic SHA-256 ID generator for PythonProjectVerificationConfig."""

import json
from hashlib import sha256

from ...parsers import LanguageId
from ..neutralization import ShellProfile
from ..process_execution import ProcessPlatformProfile
from ..rules import TaintRuleDefinition, taint_rule_definition_sha256


def python_project_verification_config_id(
    config_schema_version: str,
    language_id: LanguageId,
    interprocedural_rules: tuple[TaintRuleDefinition, ...],
    intraprocedural_rules: tuple[TaintRuleDefinition, ...],
    shell_profile: ShellProfile,
    process_platform_profile: ProcessPlatformProfile,
) -> str:
    """Generate canonical SHA-256 identifier for PythonProjectVerificationConfig."""

    payload = {
        "config_schema_version": config_schema_version,
        "language_id": language_id.value,
        "interprocedural_rules": [
            [r.rule_id, r.rule_version, taint_rule_definition_sha256(r)]
            for r in interprocedural_rules
        ],
        "intraprocedural_rules": [
            [r.rule_id, r.rule_version, taint_rule_definition_sha256(r)]
            for r in intraprocedural_rules
        ],
        "shell_profile": shell_profile.value,
        "process_platform_profile": process_platform_profile.value,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
