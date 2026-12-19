"""CLI-owned reviewed rule registry for the current Python product policy."""

from core_engine.exceptions import VerifierContractError
from core_engine.verifiers.interprocedural_rules import (
    python_interprocedural_cwe78_shell_rule,
)
from core_engine.verifiers.rule_catalog import python_cwe_94_eval_exec_manifest
from core_engine.verifiers.rule_sdk import (
    RulePipelineKind,
    RuleRegistry,
    RuleReleaseState,
    create_rule_manifest,
    create_rule_registry,
)
from core_engine.verifiers.rules.languages.python import python_cwe_78_os_system_rule

from .cli_rule_policy_lock import (
    CLI_RULE_POLICY_MANIFEST_LOCKS,
    CLI_RULE_POLICY_REGISTRY_ID,
)


def cli_default_rule_registry() -> RuleRegistry:
    """Return the three closed reviewed rules enabled by the local CLI."""

    local_rule = python_cwe_78_os_system_rule()
    local_command = create_rule_manifest(
        definition=local_rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=local_rule.analysis_profile_id,
        analysis_profile_version=local_rule.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=(
            "Exact unshadowed built-in input() to argument zero of os.system reached through a visible canonical import os is evaluated only within one function.",
            "Unproven source or sink identity is UNKNOWN; interprocedural os.system flow, aliases, and non-POSIX shell semantics are outside this profile.",
        ),
        evidence_references=(
            "docs/evidence/verifier-cli-integration-milestone-18-2026-08-21.md",
            "docs/evidence/verifier-local-finding-milestone-10-2026-08-13.md",
            "docs/evidence/verifier-rule-closure-milestone-20-2026-08-23.md",
        ),
    )
    cross_function_rule = python_interprocedural_cwe78_shell_rule()
    cross_function_command = create_rule_manifest(
        definition=cross_function_rule,
        pipeline_kind=RulePipelineKind.INTERPROCEDURAL_TAINT,
        analysis_profile_id=cross_function_rule.analysis_profile_id,
        analysis_profile_version=cross_function_rule.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=(
            "Exact unshadowed built-in input() flow to argument zero of Popen, call, check_call, check_output, or run reached through a visible canonical subprocess import is evaluated only for supported cross-function paths.",
            "Only reviewed shell-enabled subprocess shapes under the POSIX process and shell profiles are in the precise profile.",
            "Unproven source or process-target identity, explicit shell programs, and aliases make family coverage INCONCLUSIVE rather than passing silently.",
        ),
        evidence_references=(
            "docs/evidence/verifier-cli-integration-milestone-18-2026-08-21.md",
            "docs/evidence/verifier-interprocedural-finding-milestone-13-3-2026-08-19.md",
            "docs/evidence/verifier-rule-closure-milestone-20-2026-08-23.md",
        ),
    )
    code_execution = python_cwe_94_eval_exec_manifest()
    registry = create_rule_registry(
        (local_command, cross_function_command, code_execution)
    )
    manifest_locks = tuple(
        (
            reference.rule_id,
            reference.rule_version,
            manifest.definition_sha256,
            manifest.manifest_id,
        )
        for reference, manifest in registry.manifests.items()
    )
    if (
        registry.registry_id != CLI_RULE_POLICY_REGISTRY_ID
        or manifest_locks != CLI_RULE_POLICY_MANIFEST_LOCKS
    ):
        raise VerifierContractError(
            "Closed CLI rule policy identity drifted without a policy version change.",
            f"Actual registry_id={registry.registry_id}; manifest_locks={manifest_locks!r}.",
        )
    return registry
