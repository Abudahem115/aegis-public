"""Build copied value-flow and satisfying-path evidence for one finding."""

from ..contracts import (
    FindingEvidence,
    FindingNeutralizationEvidence,
    FindingPathLiteral,
)
from ..rules import RuleCandidate
from ..violations import CandidateViolationConstraint
from .candidate_violation_witness import CandidateViolationWitness
from .constants import FINDING_EVIDENCE_SCHEMA_VERSION


def candidate_finding_evidence(
    candidate: RuleCandidate,
    constraint: CandidateViolationConstraint,
    witness: CandidateViolationWitness,
) -> FindingEvidence:
    """Copy exact candidate, witness, and recognized-mechanism evidence."""

    neutralization_evidence = tuple(
        FindingNeutralizationEvidence(
            mechanism=item.mechanism.value,
            target_path=item.target_path,
            span=item.span,
            protected_source_spans=item.protected_source_spans,
        )
        for item in constraint.neutralization_evaluation.evidence
    )
    return FindingEvidence(
        evidence_schema_version=FINDING_EVIDENCE_SCHEMA_VERSION,
        module_id=candidate.module_id,
        function_definition_id=candidate.function_definition_id,
        taint_flow_id=candidate.taint_flow_id,
        source_target_path=candidate.source_target_path,
        source_span=candidate.source_span,
        sink_target_path=candidate.sink_target_path,
        sink_span=candidate.sink_span,
        sink_argument_index=candidate.sink_argument_index,
        definition_ids=candidate.evidence_definition_ids,
        witness_path_id=witness.path_id,
        witness_cfg_node_ids=witness.cfg_node_ids,
        witness_edge_kinds=tuple(kind.value for kind in witness.edge_kinds),
        witness_literals=tuple(
            FindingPathLiteral(
                cfg_node_id=literal.cfg_node_id,
                predicate_id=literal.predicate_id,
                expected_value=literal.expected_value,
            )
            for literal in witness.literals
        ),
        neutralization_evidence=neutralization_evidence,
    )
