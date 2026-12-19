"""Bind one computed repair edit to a baseline result as a PatchProposal.

The edit strategies decide what to change; this makes that decision a proposal
the product pipeline can re-verify, test, show to a person and apply. It is
only a proposal: whether it removed the finding is decided by the full-project
re-scan, and whether it kept the program working by the functional tests.
"""

import hashlib

from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ....verifiers.contracts import Finding
from ....verifiers.interprocedural_findings import InterproceduralFinding
from ....verifiers.project_verification import ProjectVerificationResult
from ...contracts import PatchProposal, patch_proposal_contract_error, patch_proposal_id
from ...contracts.patch_constants import PATCH_PROPOSAL_SCHEMA_VERSION
from .python_repair_edit import PythonRepairEdit


def python_repair_edit_proposal(
    edit: PythonRepairEdit | None,
    snapshot: FileSnapshot,
    module: ProjectModule,
    baseline_result: ProjectVerificationResult,
    finding: Finding | InterproceduralFinding,
) -> PatchProposal | None:
    """Return a contract-valid proposal for the edit, or None."""

    if (
        edit is None
        or not isinstance(finding, Finding)
        or module.module_id != finding.evidence.module_id
        or module.parsed_module.source_sha256 != snapshot.sha256
    ):
        return None
    span = edit.target_span
    target_source_sha256 = hashlib.sha256(snapshot.content[span.start_byte : span.end_byte]).hexdigest()
    proposal_id = patch_proposal_id(
        PATCH_PROPOSAL_SCHEMA_VERSION,
        baseline_result.result_id,
        finding.finding_id,
        finding.rule_id,
        finding.rule_version,
        finding.cwe_id,
        module.parsed_module.language_id.value,
        module.module_id,
        edit.strategy_id,
        edit.strategy_version,
        span,
        snapshot.sha256,
        target_source_sha256,
        edit.replacement_source,
        edit.rationale,
        edit.required_import,
    )
    proposal = PatchProposal(
        proposal_schema_version=PATCH_PROPOSAL_SCHEMA_VERSION,
        proposal_id=proposal_id,
        baseline_result=baseline_result,
        finding=finding,
        source_snapshot=snapshot,
        module=module,
        finding_id=finding.finding_id,
        rule_id=finding.rule_id,
        rule_version=finding.rule_version,
        cwe_id=finding.cwe_id,
        language_id=module.parsed_module.language_id,
        module_id=module.module_id,
        codemod_strategy_id=edit.strategy_id,
        codemod_strategy_version=edit.strategy_version,
        target_span=span,
        source_sha256=snapshot.sha256,
        target_source_sha256=target_source_sha256,
        replacement_source=edit.replacement_source,
        rationale=edit.rationale,
        required_import=edit.required_import,
    )
    if patch_proposal_contract_error(proposal) is not None:
        return None
    return proposal
