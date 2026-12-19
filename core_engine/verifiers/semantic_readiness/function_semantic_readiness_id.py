"""Deterministic SHA-256 ID generator for FunctionSemanticReadiness."""

import json
from hashlib import sha256

from ..comprehension_semantics import ComprehensionCompleteness
from ..dynamic_semantics import DynamicBoundaryCompleteness
from ..exception_semantics import ExceptionBoundaryCompleteness
from ..literal_location_semantics import LiteralLocationCompleteness
from .semantic_readiness_completeness import SemanticReadinessCompleteness


def function_semantic_readiness_id(
    definition_id: str,
    module_id: str,
    source_sha256: str,
    exception_completeness: ExceptionBoundaryCompleteness,
    dynamic_completeness: DynamicBoundaryCompleteness,
    comprehension_completeness: ComprehensionCompleteness,
    literal_location_completeness: LiteralLocationCompleteness,
    completeness: SemanticReadinessCompleteness,
    uncertainty_reasons: tuple[str, ...],
) -> str:
    """Generate canonical SHA-256 identifier for FunctionSemanticReadiness."""

    payload = {
        "definition_id": definition_id,
        "module_id": module_id,
        "source_sha256": source_sha256,
        "exception_completeness": exception_completeness.value,
        "dynamic_completeness": dynamic_completeness.value,
        "comprehension_completeness": comprehension_completeness.value,
        "literal_location_completeness": literal_location_completeness.value,
        "completeness": completeness.value,
        "uncertainty_reasons": list(uncertainty_reasons),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
