"""Validate the fail-closed policy for the research-only evidence flag.

--benchmark-evidence is a research/internal switch, not a user feature. Every
rule below exists so it can never silently produce something other than what
was asked for:

- JSON only, because the text renderer has no evidence section and would
  drop the block without saying so.
- Full verification only, since the evidence block describes a
  ProjectVerificationResult that earlier pipeline stages never produce.

Container isolation is *not* judged here. Whether a container run can produce
evidence depends on the resolved image's advertised protocol capability,
which is only known after inspection -- so that check belongs in
run_docker_frontend, where it still runs before any container is created.
"""

from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .pipeline_stage import PipelineStage


def validate_benchmark_evidence_policy(
    benchmark_evidence: bool,
    output_format: str,
    stop_after: PipelineStage,
) -> None:
    """Reject every combination that cannot deliver complete evidence."""

    if not benchmark_evidence:
        return
    if output_format != "json":
        raise SandboxExecutionError(
            "--benchmark-evidence requires --format json.",
            "The text report has no evidence section and would discard it.",
        )
    if stop_after is not PipelineStage.VERIFICATION:
        raise SandboxExecutionError(
            "--benchmark-evidence requires a full verification scan.",
            f"Requested stage: {stop_after.value}.",
        )
