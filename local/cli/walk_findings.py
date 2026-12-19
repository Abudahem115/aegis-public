"""List a patch preview's findings in report order, with what can repair each."""

from core_engine.verifiers.contracts import Finding
from core_engine.verifiers.interprocedural_findings import InterproceduralFinding
from local.patching.local_patch_run import LocalPatchRun

from .cli_finding_row import cli_finding_row
from .walk_finding import WalkFinding


def walk_findings(run: LocalPatchRun) -> list[WalkFinding]:
    """Return every finding once, ordered as `findings_to_dicts` orders them.

    Both pipelines are read, as the report reads them, and each row keeps the
    finding's id so the walk can find that finding's proposals.
    """

    result = run.baseline.verification_result
    if result is None:
        return []
    modules = run.baseline.modules
    path_by_module_id = {
        module.module_id: module.parsed_module.path for module in modules
    }
    if len(run.baseline.relative_paths) == len(modules):
        path_by_module_id = {
            module.module_id: relative
            for module, relative in zip(
                modules, run.baseline.relative_paths, strict=True
            )
        }
    hashes_by_module_id = (
        {
            module.module_id: snapshot.sha256
            for module, snapshot in zip(modules, run.baseline.snapshots, strict=True)
        }
        if len(run.baseline.snapshots) == len(modules)
        else {}
    )
    proposed = {
        evaluation.outcome.proposal.finding_id for evaluation in run.evaluations
    }
    deferred = set(run.deferred_finding_ids)
    local: tuple[Finding, ...] = (
        result.verification_result.findings
        if result.verification_result is not None
        else ()
    )
    crossing: tuple[InterproceduralFinding, ...] = result.findings
    entries: list[WalkFinding] = []
    for finding in local:
        module_id = finding.evidence.module_id
        path = path_by_module_id.get(module_id, module_id)
        row = cli_finding_row(finding, "intraprocedural", path, path)
        if module_id in hashes_by_module_id:
            row["sink"]["snapshot_sha256"] = hashes_by_module_id[module_id]
        entries.append(
            WalkFinding(
                row,
                finding.finding_id,
                finding.finding_id in proposed,
                finding.finding_id not in deferred,
            )
        )
    for project_finding in crossing:
        evidence = project_finding.evidence
        row = cli_finding_row(
            project_finding,
            "interprocedural",
            path_by_module_id.get(evidence.source_module_id, evidence.source_module_id),
            path_by_module_id.get(evidence.sink_module_id, evidence.sink_module_id),
        )
        if evidence.sink_module_id in hashes_by_module_id:
            row["sink"]["snapshot_sha256"] = hashes_by_module_id[evidence.sink_module_id]
        entries.append(
            WalkFinding(
                row,
                project_finding.finding_id,
                project_finding.finding_id in proposed,
                project_finding.finding_id not in deferred,
            )
        )
    entries.sort(key=WalkFinding.order_key)
    return entries
