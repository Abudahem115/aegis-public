"""Structural validation for immutable interprocedural finding value contracts."""

import re

from ...parsers import SourceSpan
from ...parsers.source_span_is_within import source_span_is_within
from ..contracts import (
    AnalysisBound,
    FindingAssessment,
    FindingCompleteness,
    FindingNeutralizationEvidence,
    FindingPathLiteral,
    FindingVerificationBasis,
    SolverLimits,
    analysis_bounds_sha256,
    finding_witness_id,
    finding_witness_path_id,
    logical_finding_id,
    solver_limits_contract_error,
)
from ..contracts.finding_limits import (
    MAX_FINDING_ANALYSIS_BOUNDS,
    MAX_FINDING_DEFINITION_IDS,
    MAX_FINDING_LIMITATIONS,
    MAX_FINDING_MESSAGE_LENGTH,
    MAX_FINDING_NEUTRALIZATION_EVIDENCE,
    MAX_FINDING_PROTECTED_SOURCE_SPANS,
    MAX_FINDING_TARGET_PATH_PARTS,
    MAX_FINDING_TEXT_LENGTH,
    MAX_FINDING_WITNESS_LITERALS,
    MAX_FINDING_WITNESS_NODES,
)
from ..contracts.finding_neutralization_evidence_order_key import (
    finding_neutralization_evidence_order_key,
)
from ..interprocedural_multihop import (
    InterproceduralCallChain,
    interprocedural_call_chain_contract_error,
)
from .constants import (
    INTERPROCEDURAL_CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION,
    INTERPROCEDURAL_FINDING_ANALYSIS_BOUNDS_PROFILE_ID,
    INTERPROCEDURAL_FINDING_ANALYSIS_BOUNDS_PROFILE_VERSION,
    INTERPROCEDURAL_FINDING_ASSESSMENT_SCHEMA_VERSION,
    INTERPROCEDURAL_FINDING_EVIDENCE_SCHEMA_VERSION,
    INTERPROCEDURAL_FINDING_SCHEMA_VERSION,
    INTERPROCEDURAL_FINDING_SCOPE_SCHEMA_VERSION,
)
from .interprocedural_finding import InterproceduralFinding
from .interprocedural_finding_evidence import InterproceduralFindingEvidence
from .interprocedural_finding_scope import InterproceduralFindingScope


def interprocedural_finding_structure_contract_error(value: object) -> str | None:
    """Return the first malformed interprocedural finding value or nested field."""

    if not isinstance(value, InterproceduralFinding):
        return f"Expected InterproceduralFinding, got {type(value).__name__}."
    if (
        value.finding_schema_version != INTERPROCEDURAL_FINDING_SCHEMA_VERSION
        or re.fullmatch(r"finding:[0-9a-f]{64}", value.finding_id) is None
        or not isinstance(value.rule_id, str)
        or not value.rule_id
        or "\x00" in value.rule_id
        or len(value.rule_id) > MAX_FINDING_TEXT_LENGTH
        or not isinstance(value.rule_version, str)
        or not value.rule_version
        or "\x00" in value.rule_version
        or len(value.rule_version) > MAX_FINDING_TEXT_LENGTH
        or not isinstance(value.cwe_id, str)
        or re.fullmatch(r"CWE-[1-9][0-9]*", value.cwe_id) is None
        or not isinstance(value.candidate_id, str)
        or not value.candidate_id
        or "\x00" in value.candidate_id
        or len(value.candidate_id) > MAX_FINDING_TEXT_LENGTH
        or not isinstance(value.message, str)
        or not value.message
        or "\x00" in value.message
        or len(value.message) > MAX_FINDING_MESSAGE_LENGTH
    ):
        return "Finding identity, rule metadata, or message is malformed."
    assessment = value.assessment
    if not isinstance(assessment, FindingAssessment):
        return "Finding assessment is not a contract value."
    assessment_limits = SolverLimits(
        timeout_ms=assessment.solver_timeout_ms,
        resource_limit=assessment.solver_resource_limit,
    )
    if (
        assessment.assessment_schema_version
        != INTERPROCEDURAL_FINDING_ASSESSMENT_SCHEMA_VERSION
        or re.fullmatch(r"assessment:[0-9a-f]{64}", assessment.assessment_id) is None
        or assessment.verification_basis
        is not FindingVerificationBasis.BOUNDED_FORMAL_VERIFICATION
        or assessment.completeness is not FindingCompleteness.COMPLETE_FOR_MODELED_SCOPE
        or not isinstance(assessment.constraint_id, str)
        or not assessment.constraint_id
        or "\x00" in assessment.constraint_id
        or len(assessment.constraint_id) > MAX_FINDING_TEXT_LENGTH
        or re.fullmatch(r"[0-9a-f]{64}", assessment.formula_sha256) is None
        or re.fullmatch(r"[0-9a-f]{64}", assessment.evaluation_sha256) is None
        or re.fullmatch(r"witness:[0-9a-f]{64}", assessment.witness_id) is None
        or assessment.witness_schema_version
        != INTERPROCEDURAL_CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION
        or not isinstance(assessment.solver_name, str)
        or not assessment.solver_name
        or "\x00" in assessment.solver_name
        or len(assessment.solver_name) > MAX_FINDING_TEXT_LENGTH
        or not isinstance(assessment.solver_version, str)
        or not assessment.solver_version
        or "\x00" in assessment.solver_version
        or len(assessment.solver_version) > MAX_FINDING_TEXT_LENGTH
        or solver_limits_contract_error(assessment_limits) is not None
    ):
        return "Finding assessment identity, method, or solver provenance is malformed."
    scope = value.scope
    if not isinstance(scope, InterproceduralFindingScope):
        return "Finding scope is not a contract value."
    version_values = (
        scope.rule_schema_version,
        scope.policy_schema_version,
        scope.policy_id,
        scope.policy_version,
        scope.cfg_schema_version,
        scope.data_flow_schema_version,
        scope.rule_result_schema_version,
        scope.multi_hop_schema_version,
        scope.multi_hop_result_id,
        scope.terminal_seed_kind,
        scope.path_constraint_schema_version,
        scope.path_encoding_profile,
        scope.violation_constraint_schema_version,
        scope.violation_encoding_profile,
        scope.neutralization_schema_version,
        scope.neutralization_profile_id,
        scope.neutralization_profile_version,
        scope.neutralization_outcome,
        scope.command_context_id,
        scope.command_context_version,
        scope.shell_profile,
    )
    if (
        scope.scope_schema_version != INTERPROCEDURAL_FINDING_SCOPE_SCHEMA_VERSION
        or re.fullmatch(r"[0-9a-f]{64}", scope.source_sha256) is None
        or any(
            not isinstance(item, str)
            or not item
            or "\x00" in item
            or len(item) > MAX_FINDING_TEXT_LENGTH
            for item in version_values
        )
        or re.fullmatch(r"[0-9a-f]{64}", scope.policy_sha256) is None
        or re.fullmatch(r"[0-9a-f]{64}", scope.command_context_sha256) is None
        or not isinstance(scope.call_chain_hop_count, int)
        or isinstance(scope.call_chain_hop_count, bool)
        or scope.call_chain_hop_count < 1
        or scope.analysis_bounds_profile_id
        != INTERPROCEDURAL_FINDING_ANALYSIS_BOUNDS_PROFILE_ID
        or scope.analysis_bounds_profile_version
        != INTERPROCEDURAL_FINDING_ANALYSIS_BOUNDS_PROFILE_VERSION
        or not isinstance(scope.analysis_bounds, tuple)
        or not scope.analysis_bounds
        or len(scope.analysis_bounds) > MAX_FINDING_ANALYSIS_BOUNDS
        or any(not isinstance(bound, AnalysisBound) for bound in scope.analysis_bounds)
    ):
        return "Finding modeled scope identity, versions, or bounds are malformed."
    bound_names = tuple(bound.name for bound in scope.analysis_bounds)
    if (
        any(
            not isinstance(bound.name, str)
            or re.fullmatch(r"[a-z0-9_.]+", bound.name) is None
            or not isinstance(bound.value, int)
            or isinstance(bound.value, bool)
            or bound.value <= 0
            for bound in scope.analysis_bounds
        )
        or bound_names != tuple(sorted(set(bound_names)))
        or scope.analysis_bounds_sha256
        != analysis_bounds_sha256(
            scope.analysis_bounds_profile_id,
            scope.analysis_bounds_profile_version,
            scope.analysis_bounds,
        )
        or not isinstance(scope.limitations, tuple)
        or not scope.limitations
        or len(scope.limitations) > MAX_FINDING_LIMITATIONS
        or any(
            not isinstance(item, str)
            or re.fullmatch(r"[a-z0-9_.:-]+", item) is None
            or len(item) > MAX_FINDING_TEXT_LENGTH
            for item in scope.limitations
        )
        or scope.limitations != tuple(sorted(set(scope.limitations)))
    ):
        return "Finding analysis bounds, digest, or limitations are malformed."
    evidence = value.evidence
    if not isinstance(evidence, InterproceduralFindingEvidence):
        return "Finding evidence is not a contract value."
    if (
        evidence.evidence_schema_version
        != INTERPROCEDURAL_FINDING_EVIDENCE_SCHEMA_VERSION
        or not isinstance(evidence.source_module_id, str)
        or not evidence.source_module_id
        or "\x00" in evidence.source_module_id
        or len(evidence.source_module_id) > MAX_FINDING_TEXT_LENGTH
        or not isinstance(evidence.source_definition_id, str)
        or not evidence.source_definition_id
        or "\x00" in evidence.source_definition_id
        or len(evidence.source_definition_id) > MAX_FINDING_TEXT_LENGTH
        or not isinstance(evidence.sink_module_id, str)
        or not evidence.sink_module_id
        or "\x00" in evidence.sink_module_id
        or len(evidence.sink_module_id) > MAX_FINDING_TEXT_LENGTH
        or not isinstance(evidence.sink_definition_id, str)
        or not evidence.sink_definition_id
        or "\x00" in evidence.sink_definition_id
        or len(evidence.sink_definition_id) > MAX_FINDING_TEXT_LENGTH
        or not isinstance(evidence.source_span, SourceSpan)
        or not source_span_is_within(evidence.source_span, evidence.source_span)
        or not isinstance(evidence.sink_span, SourceSpan)
        or not source_span_is_within(evidence.sink_span, evidence.sink_span)
        or not isinstance(evidence.sink_argument_index, int)
        or isinstance(evidence.sink_argument_index, bool)
        or evidence.sink_argument_index < 0
    ):
        return "Finding evidence identity, spans, or sink argument is malformed."
    target_paths = (evidence.source_target_path, evidence.sink_target_path)
    if any(
        not isinstance(path, tuple)
        or not path
        or len(path) > MAX_FINDING_TARGET_PATH_PARTS
        or any(
            not isinstance(part, str)
            or not part
            or "\x00" in part
            or len(part) > MAX_FINDING_TEXT_LENGTH
            for part in path
        )
        for path in target_paths
    ):
        return "Finding source or sink target path is malformed."
    if not isinstance(evidence.call_chain, InterproceduralCallChain):
        return "Finding call chain is not a contract value."
    chain_error = interprocedural_call_chain_contract_error(evidence.call_chain)
    if chain_error is not None:
        return f"Finding call chain is invalid: {chain_error}"
    if (
        not isinstance(evidence.terminal_seed_definition_ids, tuple)
        or len(evidence.terminal_seed_definition_ids) > MAX_FINDING_DEFINITION_IDS
        or any(
            not isinstance(item, str) or not item or "\x00" in item
            for item in evidence.terminal_seed_definition_ids
        )
        or not isinstance(evidence.witness_path_id, str)
        or not evidence.witness_path_id
        or "\x00" in evidence.witness_path_id
        or len(evidence.witness_path_id) > MAX_FINDING_TEXT_LENGTH
        or not isinstance(evidence.witness_cfg_node_ids, tuple)
        or not evidence.witness_cfg_node_ids
        or len(evidence.witness_cfg_node_ids) > MAX_FINDING_WITNESS_NODES
        or any(
            not isinstance(item, str)
            or not item
            or "\x00" in item
            or len(item) > MAX_FINDING_TEXT_LENGTH
            for item in evidence.witness_cfg_node_ids
        )
        or not isinstance(evidence.witness_edge_kinds, tuple)
        or len(evidence.witness_edge_kinds) != len(evidence.witness_cfg_node_ids) - 1
        or any(
            not isinstance(item, str)
            or re.fullmatch(r"[a-z_]+", item) is None
            or len(item) > MAX_FINDING_TEXT_LENGTH
            for item in evidence.witness_edge_kinds
        )
        or not isinstance(evidence.witness_literals, tuple)
        or len(evidence.witness_literals) > MAX_FINDING_WITNESS_LITERALS
        or any(
            not isinstance(item, FindingPathLiteral)
            or not isinstance(item.cfg_node_id, str)
            or not item.cfg_node_id
            or "\x00" in item.cfg_node_id
            or len(item.cfg_node_id) > MAX_FINDING_TEXT_LENGTH
            or not isinstance(item.predicate_id, str)
            or not item.predicate_id
            or "\x00" in item.predicate_id
            or len(item.predicate_id) > MAX_FINDING_TEXT_LENGTH
            or not isinstance(item.expected_value, bool)
            for item in evidence.witness_literals
        )
    ):
        return "Finding value-flow or satisfying-path evidence is malformed."
    if (
        not isinstance(evidence.neutralization_evidence, tuple)
        or len(evidence.neutralization_evidence) > MAX_FINDING_NEUTRALIZATION_EVIDENCE
        or any(
            not isinstance(item, FindingNeutralizationEvidence)
            or not isinstance(item.mechanism, str)
            or not item.mechanism
            or "\x00" in item.mechanism
            or len(item.mechanism) > MAX_FINDING_TEXT_LENGTH
            or not isinstance(item.target_path, tuple)
            or not item.target_path
            or len(item.target_path) > MAX_FINDING_TARGET_PATH_PARTS
            or any(
                not isinstance(part, str)
                or not part
                or "\x00" in part
                or len(part) > MAX_FINDING_TEXT_LENGTH
                for part in item.target_path
            )
            or not isinstance(item.span, SourceSpan)
            or not source_span_is_within(item.span, item.span)
            or not isinstance(item.protected_source_spans, tuple)
            or not item.protected_source_spans
            or len(item.protected_source_spans) > MAX_FINDING_PROTECTED_SOURCE_SPANS
            or any(
                not isinstance(span, SourceSpan)
                or not source_span_is_within(span, span)
                for span in item.protected_source_spans
            )
            for item in evidence.neutralization_evidence
        )
        or evidence.neutralization_evidence
        != tuple(
            sorted(
                set(evidence.neutralization_evidence),
                key=finding_neutralization_evidence_order_key,
            )
        )
    ):
        return "Finding neutralization evidence is malformed or unordered."
    if evidence.witness_path_id != finding_witness_path_id(
        evidence.witness_cfg_node_ids,
        evidence.witness_edge_kinds,
    ) or assessment.witness_id != finding_witness_id(
        assessment.witness_schema_version,
        value.candidate_id,
        assessment.constraint_id,
        assessment.evaluation_sha256,
        assessment.formula_sha256,
        evidence.witness_path_id,
        scope.source_sha256,
    ):
        return "Finding witness path or identity is inconsistent with copied evidence."
    if value.finding_id != logical_finding_id(
        value.finding_schema_version,
        value.rule_id,
        value.rule_version,
        value.cwe_id,
        value.candidate_id,
        assessment.constraint_id,
        scope.source_sha256,
        evidence.sink_span,
    ):
        return "Finding logical identity is inconsistent with copied evidence."
    return None
