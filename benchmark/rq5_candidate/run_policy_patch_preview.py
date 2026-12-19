"""Run the experimental policy-bound patcher without changing the frozen engine."""

from core_engine.exceptions import PatchResourceLimitError
from core_engine.parsers import LanguageId
from core_engine.verifiers.contracts import Finding
from local.cli.pipeline_stage import PipelineStage
from local.cli.run_project_frontend import run_project_frontend
from local.patching.local_patch_run import LocalPatchRun
from local.patching.patch_evaluation import PatchEvaluation
from local.patching.run_patch_reverification import run_patch_reverification

from .python_policy_bounded_patch import python_policy_bounded_patch
from .remediation_domain_policy import RemediationDomainPolicy
from .remediation_domain_policy_contract_error import (
    remediation_domain_policy_contract_error,
)


def run_policy_patch_preview(
    project_path: str,
    policy: RemediationDomainPolicy,
    finding_limit: int = 100,
) -> LocalPatchRun:
    """Return deterministic development proposals plus ordinary static replay."""

    if type(finding_limit) is not int or not 1 <= finding_limit <= 100:
        raise PatchResourceLimitError(
            "Patch finding limit is outside the supported boundary.",
            "Expected an integer from 1 through 100.",
        )
    policy_error = remediation_domain_policy_contract_error(policy)
    if policy_error is not None:
        raise ValueError(f"Invalid remediation policy: {policy_error}")
    baseline = run_project_frontend(
        project_path, LanguageId.PYTHON, PipelineStage.VERIFICATION
    )
    result = baseline.verification_result
    if result is None:
        return LocalPatchRun(baseline, (), (), ())
    local_findings = (
        result.verification_result.findings
        if result.verification_result is not None
        else ()
    )
    findings = tuple(local_findings) + tuple(result.findings)
    selected = findings[:finding_limit]
    deferred = tuple(finding.finding_id for finding in findings[finding_limit:])
    module_indexes = {
        module.module_id: index for index, module in enumerate(baseline.modules)
    }
    evaluations: list[PatchEvaluation] = []
    unsupported: list[str] = []
    for finding in selected:
        module_id = (
            finding.evidence.module_id
            if isinstance(finding, Finding)
            else finding.evidence.sink_module_id
        )
        module_index = module_indexes.get(module_id)
        if module_index is None:
            unsupported.append(finding.finding_id)
            continue
        snapshot = baseline.snapshots[module_index]
        module = baseline.modules[module_index]
        proposal = python_policy_bounded_patch(
            snapshot, module, result, finding, policy
        )
        if proposal is None:
            unsupported.append(finding.finding_id)
            continue
        relative_path = baseline.relative_paths[module_index]
        evaluations.append(
            PatchEvaluation(
                relative_path,
                run_patch_reverification(baseline, proposal, relative_path),
            )
        )
    return LocalPatchRun(baseline, tuple(evaluations), tuple(unsupported), deferred)
