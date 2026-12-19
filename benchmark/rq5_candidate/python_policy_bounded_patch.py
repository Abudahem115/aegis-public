"""Build a contract-valid development proposal from a policy-bound expression."""

import hashlib

from core_engine.parsers import ProjectModule
from core_engine.patchers.contracts import (
    PatchProposal,
    patch_proposal_contract_error,
    patch_proposal_id,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers.contracts import Finding
from core_engine.verifiers.interprocedural_findings import InterproceduralFinding
from core_engine.verifiers.project_verification import ProjectVerificationResult

from .python_policy_bounded_replacement import python_policy_bounded_replacement
from .remediation_domain_policy import RemediationDomainPolicy


def python_policy_bounded_patch(
    snapshot: FileSnapshot,
    module: ProjectModule,
    baseline_result: ProjectVerificationResult,
    finding: Finding | InterproceduralFinding,
    policy: RemediationDomainPolicy,
) -> PatchProposal | None:
    """Return one source-anchored proposal without inferring an allowed domain."""

    replacement = python_policy_bounded_replacement(snapshot, finding, policy)
    if replacement is None or module.parsed_module.source_sha256 != snapshot.sha256:
        return None
    strategy_id, replacement_source = replacement
    sink_span = finding.evidence.sink_span
    target = snapshot.content[sink_span.start_byte : sink_span.end_byte]
    target_sha256 = hashlib.sha256(target).hexdigest()
    rationale = (
        f"Restrict the dangerous operation to explicit remediation policy "
        f"{policy.policy_id}@{policy.policy_version}; reject any unlisted input "
        "through a finite conditional choice and preserve the declared benign results."
    )
    proposal_id = patch_proposal_id(
        "0.2.0",
        baseline_result.result_id,
        finding.finding_id,
        finding.rule_id,
        finding.rule_version,
        finding.cwe_id,
        module.parsed_module.language_id.value,
        module.module_id,
        strategy_id,
        "0.1.0",
        sink_span,
        snapshot.sha256,
        target_sha256,
        replacement_source,
        rationale,
    )
    proposal = PatchProposal(
        proposal_schema_version="0.2.0",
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
        codemod_strategy_id=strategy_id,
        codemod_strategy_version="0.1.0",
        target_span=sink_span,
        source_sha256=snapshot.sha256,
        target_source_sha256=target_sha256,
        replacement_source=replacement_source,
        rationale=rationale,
    )
    if patch_proposal_contract_error(proposal) is not None:
        return None
    return proposal
