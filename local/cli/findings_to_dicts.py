"""Project witnessed Findings into the shape the CLI reports.

The report carried a verdict and a count and nothing else, so an operator was
told "FINDINGS DETECTED" without being told what was found or where. Deciding
one vulnerability at a time -- the thing this tool exists for -- needs the
rule, the file, and the line.

Both pipelines are read. `ProjectVerificationResult.findings` holds only the
interprocedural Findings and the intraprocedural ones live in
`result.verification_result.findings`; the two are never merged into one
Finding-type list, and reading one side would silently under-report a real
violation. `derive_security_verdict` counts both for the same reason, and this
must agree with the count it publishes.

Nothing here decides anything. It restates Findings the verifier already
witnessed, so the verdict and the exit code are untouched.
"""

from typing import Any

from core_engine.parsers import ProjectModule
from core_engine.validation import FileSnapshot
from core_engine.verifiers.project_verification import ProjectVerificationResult

from .cli_finding_order_key import cli_finding_order_key
from .cli_finding_row import cli_finding_row


def findings_to_dicts(
    result: ProjectVerificationResult | None,
    modules: tuple[ProjectModule, ...],
    relative_paths: tuple[str, ...],
    snapshots: tuple[FileSnapshot, ...] = (),
) -> list[dict[str, Any]]:
    """Return each witnessed Finding as file, line, rule and flow.

    Deliberately not bounded by the report's `detail_limit`. `scan` passes 0
    there to suppress the structural diagnostics, and findings are the report
    rather than a diagnostic -- reusing that limit printed "FINDINGS DETECTED"
    beside an empty list, which is how the omission was found. The caller caps
    the list and records when it truncated.
    """

    if result is None:
        return []
    # Report the path the operator typed against, not the absolute one the
    # worker resolved. Modules and relative paths come from the same ordered
    # snapshots; if that ever stops holding, fall back to the absolute path
    # rather than pairing the wrong file with a finding.
    path_by_module_id = {
        module.module_id: module.parsed_module.path for module in modules
    }
    if len(relative_paths) == len(modules):
        path_by_module_id = {
            module.module_id: relative
            for module, relative in zip(modules, relative_paths, strict=True)
        }
    hashes_by_module_id = (
        {
            module.module_id: snapshot.sha256
            for module, snapshot in zip(modules, snapshots, strict=True)
        }
        if len(snapshots) == len(modules)
        else {}
    )
    rows: list[dict[str, Any]] = []
    intraprocedural = (
        result.verification_result.findings
        if result.verification_result is not None
        else ()
    )
    for local_finding in intraprocedural:
        module_id = local_finding.evidence.module_id
        resolved = path_by_module_id.get(module_id, module_id)
        row = cli_finding_row(local_finding, "intraprocedural", resolved, resolved)
        if module_id in hashes_by_module_id:
            row["sink"]["snapshot_sha256"] = hashes_by_module_id[module_id]
        rows.append(row)
    for crossing_finding in result.findings:
        evidence = crossing_finding.evidence
        source_id = evidence.source_module_id
        sink_id = evidence.sink_module_id
        row = cli_finding_row(
            crossing_finding,
            "interprocedural",
            path_by_module_id.get(source_id, source_id),
            path_by_module_id.get(sink_id, sink_id),
        )
        if sink_id in hashes_by_module_id:
            row["sink"]["snapshot_sha256"] = hashes_by_module_id[sink_id]
        rows.append(row)
    rows.sort(key=cli_finding_order_key)
    return rows
