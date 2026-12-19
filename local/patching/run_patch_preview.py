"""Synthesize and fully evaluate bounded patch proposals for one local project."""

from core_engine.exceptions import PatchResourceLimitError
from core_engine.parsers import LanguageId
from core_engine.patchers.languages.python import PythonPatcherPlugin
from core_engine.patchers.registry import create_patcher_registry, get_patcher_plugin
from core_engine.verifiers.contracts import Finding
from local.cli.pipeline_stage import PipelineStage
from local.cli.rule_policy import RulePolicy
from local.cli.run_project_frontend import run_project_frontend

from .local_patch_run import LocalPatchRun
from .patch_evaluation import PatchEvaluation
from .run_patch_reverification import run_patch_reverification


def run_patch_preview(
    project_path: str,
    language_id: LanguageId,
    finding_limit: int,
    rule_policy: RulePolicy = RulePolicy.REVIEWED,
) -> LocalPatchRun:
    """Return deterministic proposals plus full ephemeral reverify outcomes."""

    if language_id is not LanguageId.PYTHON:
        raise PatchResourceLimitError(
            "Patch synthesis is not implemented for this language.",
            f"Requested language: {language_id.value}.",
        )
    if isinstance(finding_limit, bool) or not 1 <= finding_limit <= 100:
        raise PatchResourceLimitError(
            "Patch finding limit is outside the supported boundary.",
            "Expected an integer from 1 through 100.",
        )
    baseline = run_project_frontend(
        project_path,
        language_id,
        PipelineStage.VERIFICATION,
        rule_policy=rule_policy,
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
    plugin = get_patcher_plugin(
        create_patcher_registry((PythonPatcherPlugin(),)),
        language_id,
    )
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
        proposals = plugin.propose(snapshot, module, result, finding)
        if not proposals:
            unsupported.append(finding.finding_id)
            continue
        relative_path = baseline.relative_paths[module_index]
        evaluations.extend(
            PatchEvaluation(
                relative_path,
                run_patch_reverification(
                    baseline, proposal, relative_path, rule_policy
                ),
            )
            for proposal in proposals
        )
    return LocalPatchRun(
        baseline,
        tuple(evaluations),
        tuple(unsupported),
        deferred,
    )
