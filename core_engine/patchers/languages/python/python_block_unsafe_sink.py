"""Fail-closed containment codemod for reviewed Python CWE-78/CWE-94 sinks."""

import hashlib

from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ....verifiers.contracts import Finding
from ....verifiers.interprocedural_findings import InterproceduralFinding
from ....verifiers.project_verification import ProjectVerificationResult
from ...contracts import (
    PatchProposal,
    patch_proposal_contract_error,
    patch_proposal_id,
)
from .python_finding_sink_module_id import python_finding_sink_module_id
from .sink_call_node_is_exact import sink_call_node_is_exact

CODEMOD_STRATEGY_ID = "AEGIS.PATCH.PYTHON.BLOCK-UNSAFE-SINK"
CODEMOD_STRATEGY_VERSION = "1.0.0"
_PROPOSAL_SCHEMA_VERSION = "0.2.0"
# (rule_id, rule_version, cwe_id) this containment codemod is reviewed for.
# The codemod replaces the witnessed sink call expression, so what it depends
# on is the *sink*, not where the value came from -- which is why the
# request-source rule sits beside the frozen one here: the same eval/exec
# sinks, a different declared source family.
#
# The version is part of the identity on purpose. A rule that changes its
# semantics under a new version is not covered until it is reviewed again, and
# the shipped-rule test fails when a rule's current identity is missing from
# this set, so a version bump cannot silently disable repair.
SUPPORTED_RULES = frozenset(
    {
        ("AEGIS.PYTHON.CWE-78.OS-SYSTEM", "1.0.0", "CWE-78"),
        ("AEGIS.PYTHON.CWE-78.OS-SYSTEM.REQUEST", "1.1.0-dev", "CWE-78"),
        ("AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL", "1.0.0-dev", "CWE-78"),
        (
            "AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND",
            "2.0.0",
            "CWE-78",
        ),
        ("AEGIS.PYTHON.CWE-94.EVAL-EXEC", "1.0.0", "CWE-94"),
        ("AEGIS.PYTHON.CWE-94.EVAL-EXEC.REQUEST", "1.1.0-dev", "CWE-94"),
    }
)


def python_block_unsafe_sink(
    snapshot: FileSnapshot,
    module: ProjectModule,
    baseline_result: ProjectVerificationResult,
    finding: Finding | InterproceduralFinding,
) -> PatchProposal | None:
    """Replace one exact dangerous call with inert data, subject to human review."""

    if (
        (finding.rule_id, finding.rule_version, finding.cwe_id) not in SUPPORTED_RULES
        or module.module_id != python_finding_sink_module_id(finding)
        or module.parsed_module.source_sha256 != snapshot.sha256
    ):
        return None
    sink_span = finding.evidence.sink_span
    if not sink_call_node_is_exact(snapshot.content, snapshot.path, sink_span):
        return None

    target_bytes = snapshot.content[sink_span.start_byte : sink_span.end_byte]
    replacement_source = "None"
    rationale = (
        "Fail-closed containment: disable the witnessed unsafe call expression. "
        "This intentionally changes program behavior and must be reviewed by a "
        "human before the local write boundary can apply it."
    )
    target_source_sha256 = hashlib.sha256(target_bytes).hexdigest()
    proposal_id = patch_proposal_id(
        _PROPOSAL_SCHEMA_VERSION,
        baseline_result.result_id,
        finding.finding_id,
        finding.rule_id,
        finding.rule_version,
        finding.cwe_id,
        module.parsed_module.language_id.value,
        module.module_id,
        CODEMOD_STRATEGY_ID,
        CODEMOD_STRATEGY_VERSION,
        sink_span,
        snapshot.sha256,
        target_source_sha256,
        replacement_source,
        rationale,
    )
    proposal = PatchProposal(
        proposal_schema_version=_PROPOSAL_SCHEMA_VERSION,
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
        codemod_strategy_id=CODEMOD_STRATEGY_ID,
        codemod_strategy_version=CODEMOD_STRATEGY_VERSION,
        target_span=sink_span,
        source_sha256=snapshot.sha256,
        target_source_sha256=target_source_sha256,
        replacement_source=replacement_source,
        rationale=rationale,
    )
    if patch_proposal_contract_error(proposal) is not None:
        return None
    return proposal
