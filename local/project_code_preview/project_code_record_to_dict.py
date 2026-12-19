"""Allow-listed diagnostic provenance; no source code or guard literals leak."""

from typing import Any

from core_engine.verifiers.project_code_violation.project_code_violation_record import (
    ProjectCodeViolationRecord,
)
from local.benchmark.constraint_evaluation_evidence import (
    constraint_evaluation_evidence,
)
from local.benchmark.source_span_evidence import source_span_evidence


def project_code_record_to_dict(
    record: ProjectCodeViolationRecord, module_paths: dict[str, str]
) -> dict[str, Any]:
    assessment = record.control_assessment.source_assessment
    flow = assessment.flow
    witness = record.constraint.witness
    return {
        "flow_id": flow.flow_id,
        "source": {
            "path": module_paths[flow.source_module_id],
            "definition_id": flow.source_definition_id,
            "span": source_span_evidence(flow.source_span),
            "source_sha256": assessment.source_sha256,
        },
        "sink": {
            "path": module_paths[flow.sink_module_id],
            "definition_id": flow.sink_definition_id,
            "target": list(flow.sink_target_path),
            "span": source_span_evidence(flow.sink_span),
            "argument_index": flow.sink_argument_index,
            "argument_span": (
                None
                if assessment.sink_argument_span is None
                else source_span_evidence(assessment.sink_argument_span)
            ),
            "source_sha256": assessment.sink_sha256,
        },
        "call_chain": [
            {
                "hop_id": hop.hop_id,
                "from_path": module_paths[hop.from_module_id],
                "from_definition_id": hop.from_definition_id,
                "to_path": module_paths[hop.to_module_id],
                "to_definition_id": hop.to_definition_id,
                "direction": hop.direction.value,
                "call_span": source_span_evidence(hop.call_site_span),
            }
            for hop in flow.call_chain.hops
        ],
        "upstream_completeness": flow.completeness.value,
        "intrinsic_uncertainty_reasons": [
            reason.value for reason in flow.intrinsic_uncertainty_reasons
        ],
        "semantic_uncertainty_reasons": list(flow.semantic_uncertainty_reasons),
        "identity_status": assessment.status.value,
        "code_control_status": record.control_assessment.status.value,
        "path_evaluation": constraint_evaluation_evidence(
            record.control_assessment.path.evaluation
        ),
        "violation_evaluation": constraint_evaluation_evidence(record.evaluation),
        "proof_basis": record.constraint.proof_basis.value,
        "unsupported_reasons": list(record.constraint.unsupported_reasons),
        "syntax_witness": None
        if witness is None
        else {
            "template_id": witness.template_id,
            "text_sha256": witness.text_sha256,
            "syntax_kind": witness.syntax_kind,
            "parser_version": witness.parser_version,
            "grammar_version": witness.grammar_version,
            "grammar_abi": witness.grammar_abi,
        },
    }
