"""Refuse combinations that cannot preserve complete experimental provenance."""

from local.cli.pipeline_stage import PipelineStage
from local.cli.rule_policy import RulePolicy
from local.sandbox.sandbox_execution_error import SandboxExecutionError


def validate_project_code_preview_policy(
    enabled: bool,
    output_format: str,
    isolation: str,
    benchmark_evidence: bool,
    changed_only: bool,
    stage: PipelineStage,
    command: str,
    rule_policy: RulePolicy,
) -> None:
    if type(enabled) is not bool:
        raise SandboxExecutionError(
            "Experimental project-code selection must be boolean."
        )
    if not enabled:
        return
    if (
        output_format != "json"
        or isolation != "process"
        or benchmark_evidence
        or changed_only
        or stage is not PipelineStage.VERIFICATION
        or command != "scan"
        or rule_policy is not RulePolicy.DEVELOPMENT
    ):
        raise SandboxExecutionError(
            "--experimental-project-code requires a full process-isolated JSON scan under --rule-policy development.",
            "Container, benchmark evidence, changed-only, reviewed-policy and non-scan modes are not supported.",
        )
