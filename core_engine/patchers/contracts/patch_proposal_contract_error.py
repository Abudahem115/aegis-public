"""Fail-closed validation for one immutable patch proposal."""

import hashlib
import re

from ...parsers import LanguageId, ProjectModule, SourceSpan
from ...parsers.parsed_module_contract_error import parsed_module_contract_error
from ...parsers.source_span_is_within import source_span_is_within
from ...verifiers.contracts import Finding, finding_structure_contract_error
from ...verifiers.interprocedural_findings import (
    InterproceduralFinding,
    interprocedural_finding_structure_contract_error,
)
from ...verifiers.project_verification import (
    ProjectVerificationResult,
    project_verification_result_contract_error,
)
from .patch_constants import (
    MAX_PATCH_RATIONALE_LENGTH,
    MAX_PATCH_SOURCE_LENGTH,
    MAX_PATCH_TEXT_LENGTH,
    PATCH_PROPOSAL_SCHEMA_VERSION,
)
from .patch_proposal import PatchProposal
from .patch_proposal_id import patch_proposal_id
from .patch_source_snapshot_contract_error import (
    patch_source_snapshot_contract_error,
)


def patch_proposal_contract_error(value: object) -> str | None:
    """Return the first malformed proposal or cross-layer provenance mismatch."""

    if not isinstance(value, PatchProposal):
        return f"Expected PatchProposal, got {type(value).__name__}."
    if (
        value.proposal_schema_version != PATCH_PROPOSAL_SCHEMA_VERSION
        or not isinstance(value.proposal_id, str)
        or re.fullmatch(r"patch-proposal:[0-9a-f]{64}", value.proposal_id) is None
        or not isinstance(value.finding_id, str)
        or re.fullmatch(r"finding:[0-9a-f]{64}", value.finding_id) is None
        or not isinstance(value.rule_id, str)
        or not value.rule_id
        or "\x00" in value.rule_id
        or len(value.rule_id) > MAX_PATCH_TEXT_LENGTH
        or not isinstance(value.rule_version, str)
        or not value.rule_version
        or "\x00" in value.rule_version
        or len(value.rule_version) > MAX_PATCH_TEXT_LENGTH
        or not isinstance(value.cwe_id, str)
        or re.fullmatch(r"CWE-[1-9][0-9]*", value.cwe_id) is None
        or not isinstance(value.language_id, LanguageId)
    ):
        return "Patch proposal identity, rule metadata, or language is malformed."
    if (
        not isinstance(value.module_id, str)
        or not value.module_id
        or "\x00" in value.module_id
        or len(value.module_id) > MAX_PATCH_TEXT_LENGTH
        or not isinstance(value.codemod_strategy_id, str)
        or not value.codemod_strategy_id
        or "\x00" in value.codemod_strategy_id
        or len(value.codemod_strategy_id) > MAX_PATCH_TEXT_LENGTH
        or not isinstance(value.codemod_strategy_version, str)
        or not value.codemod_strategy_version
        or "\x00" in value.codemod_strategy_version
        or len(value.codemod_strategy_version) > MAX_PATCH_TEXT_LENGTH
    ):
        return "Patch proposal module or codemod strategy identity is malformed."
    if (
        not isinstance(value.target_span, SourceSpan)
        or not source_span_is_within(value.target_span, value.target_span)
        or not isinstance(value.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", value.source_sha256) is None
        or not isinstance(value.target_source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", value.target_source_sha256) is None
        or not isinstance(value.replacement_source, str)
        or not value.replacement_source
        or "\x00" in value.replacement_source
        or len(value.replacement_source) > MAX_PATCH_SOURCE_LENGTH
        or not isinstance(value.rationale, str)
        or not value.rationale
        or "\x00" in value.rationale
        or len(value.rationale) > MAX_PATCH_RATIONALE_LENGTH
    ):
        return "Patch proposal source anchor, replacement, or rationale is malformed."

    snapshot_error = patch_source_snapshot_contract_error(value.source_snapshot)
    if snapshot_error is not None:
        return f"Patch proposal source snapshot is malformed: {snapshot_error}"
    if not isinstance(value.module, ProjectModule):
        return "Patch proposal module is not a ProjectModule contract value."
    if not isinstance(value.baseline_result, ProjectVerificationResult):
        return "Patch proposal baseline is not a ProjectVerificationResult."
    if not isinstance(value.finding, (Finding, InterproceduralFinding)):
        return "Patch proposal finding is not a supported verifier contract value."

    try:
        module_error = parsed_module_contract_error(
            value.module.parsed_module,
            value.language_id,
            expected_sha256=value.source_snapshot.sha256,
            expected_size_bytes=value.source_snapshot.size_bytes,
        )
        baseline_error = project_verification_result_contract_error(
            value.baseline_result
        )
        if isinstance(value.finding, Finding):
            finding_error = finding_structure_contract_error(value.finding)
            expected_module_id = value.finding.evidence.module_id
            owned_findings = (
                value.baseline_result.verification_result.findings
                if value.baseline_result.verification_result is not None
                else ()
            )
        else:
            finding_error = interprocedural_finding_structure_contract_error(
                value.finding
            )
            expected_module_id = value.finding.evidence.sink_module_id
            owned_findings = value.baseline_result.findings
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        return (
            "Patch proposal nested provenance could not be validated safely: "
            f"{type(error).__name__}."
        )
    if module_error is not None:
        return f"Patch proposal parser module is malformed: {module_error}"
    if baseline_error is not None:
        return f"Patch proposal baseline result is malformed: {baseline_error}"
    if finding_error is not None:
        return f"Patch proposal finding is malformed: {finding_error}"
    if value.finding not in owned_findings:
        return "Patch proposal finding is not owned by its baseline project result."

    input_module = next(
        (
            item
            for item in value.baseline_result.project_input.modules
            if item.module_id == value.module_id
        ),
        None,
    )
    finding = value.finding
    sink_span = finding.evidence.sink_span
    # The edit is anchored to the finding's own evidence: either the sink it
    # names, or -- for a local finding -- an expression containing the source it
    # names. Replacing a weak generator or escaping a request value happens
    # where the value is produced, not where it is used, and nothing wider than
    # the expression holding that source may be rewritten.
    anchored = value.target_span == sink_span or (
        isinstance(finding, Finding)
        and isinstance(value.target_span, SourceSpan)
        and source_span_is_within(finding.evidence.source_span, value.target_span)
        and value.target_span.end_byte - value.target_span.start_byte
        <= MAX_PATCH_SOURCE_LENGTH
    )
    if value.required_import is not None and (
        not isinstance(value.required_import, str)
        or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", value.required_import) is None
    ):
        return "Patch proposal required import is not a plain top-level module name."
    if (
        value.finding_id != finding.finding_id
        or value.rule_id != finding.rule_id
        or value.rule_version != finding.rule_version
        or value.cwe_id != finding.cwe_id
        or value.language_id is not finding.scope.language_id
        or value.module.module_id != value.module_id
        or expected_module_id != value.module_id
        or not anchored
        or value.source_sha256 != value.source_snapshot.sha256
        or finding.scope.source_sha256 != value.source_snapshot.sha256
        or value.module.parsed_module.source_sha256 != value.source_snapshot.sha256
        or value.baseline_result.project_input.language_id is not value.language_id
        or input_module is None
        or input_module.source_sha256 != value.source_snapshot.sha256
    ):
        return "Patch proposal copied fields do not match owned cross-layer provenance."
    span = value.target_span
    if span.end_byte > value.source_snapshot.size_bytes:
        return "Patch proposal target span escapes the immutable source snapshot."
    target_bytes = value.source_snapshot.content[span.start_byte : span.end_byte]
    if not target_bytes:
        return "Patch proposal target span must identify non-empty source bytes."
    if value.target_source_sha256 != hashlib.sha256(target_bytes).hexdigest():
        return "Patch proposal target digest does not match the anchored source bytes."
    try:
        expected_id = patch_proposal_id(
            value.proposal_schema_version,
            value.baseline_result.result_id,
            value.finding_id,
            value.rule_id,
            value.rule_version,
            value.cwe_id,
            value.language_id.value,
            value.module_id,
            value.codemod_strategy_id,
            value.codemod_strategy_version,
            span,
            value.source_sha256,
            value.target_source_sha256,
            value.replacement_source,
            value.rationale,
            value.required_import,
        )
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        return f"Patch proposal identity could not be derived safely: {type(error).__name__}."
    if value.proposal_id != expected_id:
        return "Patch proposal identity is inconsistent with its owned fields."
    return None
