"""Build copied cross-function value-flow and satisfying-path evidence for one finding."""

from ..contracts import FindingNeutralizationEvidence, FindingPathLiteral
from ..interprocedural_rules import InterproceduralRuleCandidate
from ..interprocedural_violations import InterproceduralCandidateViolationConstraint
from .constants import INTERPROCEDURAL_FINDING_EVIDENCE_SCHEMA_VERSION
from .interprocedural_candidate_violation_witness import (
    InterproceduralCandidateViolationWitness,
)
from .interprocedural_finding_evidence import InterproceduralFindingEvidence


def interprocedural_candidate_finding_evidence(
    candidate: InterproceduralRuleCandidate,
    constraint: InterproceduralCandidateViolationConstraint,
    witness: InterproceduralCandidateViolationWitness,
) -> InterproceduralFindingEvidence:
    """Copy exact candidate, call-chain, witness, and recognized-mechanism evidence."""

    flow = candidate.evidence.multi_hop_flow
    neutralization_evidence = tuple(
        FindingNeutralizationEvidence(
            mechanism=item.mechanism.value,
            target_path=item.target_path,
            span=item.span,
            protected_source_spans=item.protected_source_spans,
        )
        for item in constraint.neutralization_evaluation.evidence
    )
    return InterproceduralFindingEvidence(
        evidence_schema_version=INTERPROCEDURAL_FINDING_EVIDENCE_SCHEMA_VERSION,
        source_module_id=flow.source_module_id,
        source_definition_id=flow.source_definition_id,
        source_span=flow.source_span,
        source_target_path=flow.source_target_path,
        sink_module_id=flow.sink_module_id,
        sink_definition_id=flow.sink_definition_id,
        sink_span=flow.sink_span,
        sink_target_path=flow.sink_target_path,
        sink_argument_index=flow.sink_argument_index,
        call_chain=flow.call_chain,
        terminal_seed_definition_ids=flow.terminal_seed_definition_ids,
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
